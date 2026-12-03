import { describe, expect, test } from "bun:test"
import { EgressPolicy } from "../src/egress-policy.js"

describe("EgressPolicy protection and dev loopback support", () => {
  test("blocks cloud metadata, link-local, unspecified, multicast, and IPv4-mapped/NAT64/6to4 bypasses", () => {
    const policy = EgressPolicy.makePolicy({ allowPrivateLan: true })
    const blocked = [
      ["169.254.169.254", 80, "169.254.169.254"],
      ["169.254.170.2", 80, "169.254.170.2"],
      ["100.100.100.200", 80, "100.100.100.200"],
      ["metadata.google.internal", 80, "169.254.169.254"],
      ["metadata.goog", 80, "1.1.1.1"],
      ["fd00:ec2::254", 80, "fd00:ec2::254"],
      ["fe80::1", 80, "fe80::1"],
      ["::ffff:169.254.169.254", 80, "::ffff:169.254.169.254"],
      ["64:ff9b::169.254.169.254", 80, "64:ff9b::169.254.169.254"],
      ["2002:a9fe:a9fe::1", 80, "2002:a9fe:a9fe::1"],
      ["0.0.0.0", 80, "0.0.0.0"],
      ["::", 80, "::"],
      ["224.0.0.1", 80, "224.0.0.1"],
      ["255.255.255.255", 80, "255.255.255.255"],
    ] as const
    for (const [host, port, ip] of blocked) {
      expect(policy.evaluateAddress(host, port, ip).allowed).toBe(false)
    }
    // Non-standard decimal/hex IPv4 literals resolve and classify as metadata too
    expect(EgressPolicy.parseIpLiteral("2852039166")).toEqual({ address: "169.254.169.254", family: 4 })
    expect(EgressPolicy.parseIpLiteral("0xa9fea9fe")).toEqual({ address: "169.254.169.254", family: 4 })
  })

  test("distinguishes public, loopback and explicitly granted private destinations", () => {
    const policy = EgressPolicy.makePolicy({ reservedLocalPorts: () => new Set([4096]), allowPrivateLan: false })
    const allowed = (name: string, port: number, ip: string) => policy.evaluateAddress(name, port, ip).allowed
    expect(allowed("example.com", 443, "93.184.216.34")).toBe(true)
    expect(allowed("localhost", 5173, "::1")).toBe(true)
    expect(allowed("app.localhost", 24678, "127.0.0.1")).toBe(true)
    expect(allowed("localhost", 4096, "::1")).toBe(false)
    expect(allowed("localhost", 22, "127.0.0.1")).toBe(false)
    expect(allowed("preview.example", 5173, "127.0.0.1")).toBe(false)
    expect(allowed("dev.internal", 5173, "192.168.1.50")).toBe(false)
    policy.grant("dev.internal", 5173, [24678])
    expect(allowed("dev.internal", 5173, "192.168.1.50")).toBe(true)
    expect(allowed("dev.internal", 24678, "192.168.1.50")).toBe(true)
    expect(allowed("dev.internal", 9999, "192.168.1.50")).toBe(false)
    expect(() => policy.grant("169.254.169.254", 80)).toThrow(EgressPolicy.EgressDeniedError)
    expect(() => policy.grant("localhost", 4096)).toThrow(EgressPolicy.EgressDeniedError)
    expect(() => policy.grant("dev.internal", 22)).toThrow(EgressPolicy.EgressDeniedError)
  })

  test("rejects a mixed DNS answer even when the first address is allowed", async () => {
    const policy = EgressPolicy.makePolicy({
      resolve: async () => [
        { address: "93.184.216.34", family: 4 },
        { address: "::1", family: 6 },
      ],
    })
    await expect(policy.resolveTarget({ host: "preview.example", port: 5173 })).rejects.toThrow(
      EgressPolicy.EgressDeniedError,
    )
  })

  test("parses valid allowedOrigins forms and rejects unsafe or malformed entries", () => {
    expect(EgressPolicy.parseAllowedOrigin("http://assets.dev.example:3001")).toEqual({
      kind: "exact",
      host: "assets.dev.example",
      port: 3001,
    })
    expect(EgressPolicy.parseAllowedOrigin("https://assets.dev.example/path?x=1")).toEqual({
      kind: "exact",
      host: "assets.dev.example",
      port: 443,
    })
    expect(EgressPolicy.parseAllowedOrigin("http://assets.dev.example")).toEqual({
      kind: "exact",
      host: "assets.dev.example",
      port: 80,
    })
    expect(EgressPolicy.parseAllowedOrigin("ws://hmr.dev.example:24678")).toEqual({
      kind: "exact",
      host: "hmr.dev.example",
      port: 24678,
    })
    expect(EgressPolicy.parseAllowedOrigin("assets.dev.example:3001")).toEqual({
      kind: "exact",
      host: "assets.dev.example",
      port: 3001,
    })
    expect(EgressPolicy.parseAllowedOrigin("assets.dev.example")).toEqual({
      kind: "exact",
      host: "assets.dev.example",
    })
    expect(EgressPolicy.parseAllowedOrigin("*.dev.example")).toEqual({
      kind: "wildcard",
      host: "dev.example",
    })
    expect(EgressPolicy.parseAllowedOrigin("http://*.dev.example:3001")).toEqual({
      kind: "wildcard",
      host: "dev.example",
      port: 3001,
    })
    expect(EgressPolicy.parseAllowedOrigin("[::1]:3001")).toEqual({
      kind: "exact",
      host: "::1",
      port: 3001,
    })
    expect(EgressPolicy.parseAllowedOrigin("192.168.1.50:5173")).toEqual({
      kind: "exact",
      host: "192.168.1.50",
      port: 5173,
    })

    const rejected = [
      "",
      "   ",
      "*",
      "*.",
      "*.*.dev.example",
      "assets*.dev.example",
      "ftp://assets.dev.example:3001",
      "http://user:pass@assets.dev.example:3001",
      "assets.dev.example:0",
      "assets.dev.example:65536",
      "assets.dev.example:22",
      "assets.dev.example:2375",
      "metadata.google.internal",
      "http://169.254.169.254",
      "2852039166",
      "fe80::1",
      "0.0.0.0",
      "*.127.0.0.1",
      "*.metadata.google.internal",
    ]
    for (const input of rejected) {
      expect(EgressPolicy.parseAllowedOrigin(input)).toBeUndefined()
    }
  })

  test("allows configured split-origin loopback and private dev origins without weakening core blocks", () => {
    const policy = EgressPolicy.makePolicy({
      reservedLocalPorts: () => new Set([4096]),
      allowPrivateLan: false,
      allowedOrigins: [
        "http://assets.dev.example:3001",
        "*.studio.test",
        "api.lan.internal:4000",
        "169.254.169.254",
        "*",
      ],
    })
    const allowed = (name: string, port: number, ip: string) => policy.evaluateAddress(name, port, ip).allowed

    // Exact split-origin loopback allowlist entry matches only its host and port
    expect(allowed("assets.dev.example", 3001, "127.0.0.1")).toBe(true)
    expect(allowed("assets.dev.example", 3001, "::1")).toBe(true)
    expect(allowed("assets.dev.example", 3002, "127.0.0.1")).toBe(false)
    expect(allowed("other.dev.example", 3001, "127.0.0.1")).toBe(false)

    // Subdomain wildcard matches strict subdomains on non-management ports only
    expect(allowed("vite.studio.test", 3001, "127.0.0.1")).toBe(true)
    expect(allowed("hmr.studio.test", 24678, "127.0.0.1")).toBe(true)
    expect(allowed("studio.test", 3001, "127.0.0.1")).toBe(false)
    expect(allowed("evilstudio.test", 3001, "127.0.0.1")).toBe(false)
    expect(allowed("vite.studio.test", 22, "127.0.0.1")).toBe(false)
    expect(allowed("vite.studio.test", 4096, "127.0.0.1")).toBe(false)

    // Works identically for private LAN split-origin setups
    expect(allowed("api.lan.internal", 4000, "192.168.1.50")).toBe(true)
    expect(allowed("api.lan.internal", 4001, "192.168.1.50")).toBe(false)

    // Cloud metadata and bare wildcard are still blocked
    expect(allowed("169.254.169.254", 80, "169.254.169.254")).toBe(false)
    expect(allowed("unlisted.example", 3001, "127.0.0.1")).toBe(false)
  })

  test("reads OPENCODE_BROWSER_ALLOWED_ORIGINS from environment", () => {
    expect(EgressPolicy.readAllowedOriginsEnv({})).toEqual([])
    expect(
      EgressPolicy.readAllowedOriginsEnv({
        OPENCODE_BROWSER_ALLOWED_ORIGINS: "http://assets.dev.example:3001, *.dev.example  api.internal:4000",
      }),
    ).toEqual(["http://assets.dev.example:3001", "*.dev.example", "api.internal:4000"])
  })
})
