// Locks the engine-specific SQL error fingerprints. Each engine's sample is
// checked against its own fingerprint (not "any of them"), so a sample that
// only matches through an overlapping older pattern fails here.
import { describe, it, expect } from "vitest";
import type { Client } from "@modelcontextprotocol/protocol";
import { runScan } from "../../src/engine/scanner.js";
import type { ForgeSession } from "../../src/transports/factory.js";
import { defaultConfig, validateConfig } from "../../src/config/loader.js";
import type { ScanTarget } from "../../src/types.js";
import { SQL_ERROR_SIGNALS } from "../../src/payloads/injection.js";

// Signal indexes in SQL_ERROR_SIGNALS (locked here so a reorder is visible).
const SIG = {
  sqlite: 0,
  pgSyntax: 1,
  pgUnterminated: 2,
  mysql: 3,
  oracle: 4,
  mssqlUnclosed: 5,
  sqliteNear: 6,
  mariadb: 7,
  cockroach: 8,
  firebird: 9,
  db2: 10,
  trino: 11,
  trinoParser: 12,
} as const;

const engines: { engine: string; signal: RegExp; positive: string; negative: string }[] = [
  {
    engine: "MariaDB",
    signal: SQL_ERROR_SIGNALS[SIG.mariadb]!,
    positive:
      "You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version for the right syntax to use near ''' at line 1",
    negative: "MariaDB server version support is documented in the compatibility matrix.",
  },
  {
    engine: "CockroachDB pgerror",
    signal: SQL_ERROR_SIGNALS[SIG.cockroach]!,
    positive: 'ERROR: unimplemented: unsupported comparison operator: <string> = <int>',
    negative: "unimplemented: tracked as a follow-up in the roadmap.",
  },
  {
    engine: "CockroachDB parser",
    signal: SQL_ERROR_SIGNALS[SIG.cockroach]!,
    positive: "invalid syntax: statement ignored: at or near \"'\": syntax error",
    negative: "invalid syntax highlighting was reported by the editor plugin.",
  },
  {
    engine: "Firebird / InterBase",
    signal: SQL_ERROR_SIGNALS[SIG.firebird]!,
    positive: "Dynamic SQL Error SQL error code = -104 Token unknown - line 1, column 8",
    negative: "Dynamic SQL generation lives in the query builder module.",
  },
  {
    engine: "Firebird token detail",
    signal: SQL_ERROR_SIGNALS[SIG.firebird]!,
    positive: "Token unknown - line 2, column 14",
    negative: "Token unknown handling is covered by the parser tests.",
  },
  {
    engine: "IBM Db2",
    signal: SQL_ERROR_SIGNALS[SIG.db2]!,
    positive: "DB2 SQL Error: SQLCODE=-104, SQLSTATE=42601, SQLERRMC=END-OF-STATEMENT",
    negative: "SQLCODE=-104 is documented without a SQLSTATE in the migration notes.",
  },
  {
    engine: "Trino / Presto",
    signal: SQL_ERROR_SIGNALS[SIG.trino]!,
    positive:
      "Query failed (#20260101_120000_00001_abcde): SYNTAX_ERROR: line 1:8: mismatched input '''. Expecting: <expression>",
    negative: "SYNTAX_ERROR prefixes are documented for Trino failures, not a live error.",
  },
  {
    engine: "Trino / Presto parser detail",
    signal: SQL_ERROR_SIGNALS[SIG.trinoParser]!,
    positive: "line 3:15: mismatched input ';'. Expecting: <EOF>",
    negative: "Config loaded from line 3:15: rows before the retry budget resets.",
  },
];

describe("engine-specific SQL error fingerprints", () => {
  for (const { engine, signal, positive, negative } of engines) {
    it(`detects the ${engine} error shape with its own fingerprint`, () => {
      expect(signal.test(positive), `${engine} sample missed by its own fingerprint`).toBe(true);
    });

    it(`keeps the ${engine} fingerprint quiet on its look-alike`, () => {
      expect(signal.test(negative), `${engine} look-alike produced a false positive`).toBe(false);
    });
  }

  it("keeps the PostgreSQL fingerprint off prose without a quoted identifier", () => {
    const pg = SQL_ERROR_SIGNALS[SIG.pgSyntax]!;
    expect(pg.test('ERROR: syntax error at or near "foo" at character 15')).toBe(true);
    expect(pg.test("Syntax error at or near 'foo' in config.yml")).toBe(false);
    expect(pg.test("Docs: 'syntax error at or near' is raised by the SQL layer.")).toBe(false);
  });

  it("keeps the CockroachDB fingerprint off linter prose", () => {
    const crdb = SQL_ERROR_SIGNALS[SIG.cockroach]!;
    expect(crdb.test('ERROR: invalid syntax: statement ignored: at or near "\'"')).toBe(true);
    expect(crdb.test("invalid syntax: statement ignored by the linter")).toBe(false);
  });

  it("matches Db2 SQLSTATE only as a complete five-character token", () => {
    const db2 = SQL_ERROR_SIGNALS[SIG.db2]!;
    expect(db2.test("DB2 SQL Error: SQLCODE=-104, SQLSTATE=42601, SQLERRMC=x")).toBe(true);
    expect(db2.test("SQLCODE=-104, SQLSTATE=426018")).toBe(false); // six characters
    expect(db2.test("SQLCODE=-104, SQLSTATE=42601X trailing")).toBe(false);
  });

  it("does not flag ordinary application output or documentation", () => {
    const benign = [
      "Found 3 rows matching 'mcpveil_no_match'.",
      "The query returned no results; try a broader term.",
      "Docs: see the SQL manual for supported server versions.",
      "Execution finished in 12ms with exit code 0.",
      "Syntax error at or near 'foo' in config.yml",
      "invalid syntax: statement ignored by the linter",
      "SQLSTATE=426018 is mentioned in the migration guide.",
    ];
    for (const text of benign) {
      const hit = SQL_ERROR_SIGNALS.findIndex((rx) => rx.test(text));
      expect(hit, `falsely matched signal ${hit}: ${text}`).toBe(-1);
    }
  });

  it("keeps fingerprints deterministic across repeated evaluation", () => {
    const sample = engines[0]!.positive;
    const first = SQL_ERROR_SIGNALS.map((rx) => rx.test(sample));
    const second = SQL_ERROR_SIGNALS.map((rx) => rx.test(sample));
    expect(second).toEqual(first);
  });
});

// The MariaDB sample starts with the MySQL 1064 wording, so the MySQL
// fingerprint also matches it. What #50 adds on top of the existing MySQL
// coverage is the MariaDB server-version phrase; lock that distinction in.
describe("MariaDB wording vs the existing MySQL fingerprint", () => {
  const mariaWording = "check the manual that corresponds to your MariaDB server version";

  it("MariaDB-only wording needs the MariaDB fingerprint, not the MySQL one", () => {
    expect(SQL_ERROR_SIGNALS[SIG.mariadb]!.test(mariaWording)).toBe(true);
    expect(SQL_ERROR_SIGNALS[SIG.mysql]!.test(mariaWording)).toBe(false);
  });
});

// Scanner-level: a tool whose responses stay ordinary must not raise a
// sql-injection finding even when the payloads echo back in an error text.
describe("scanner-level clean output", () => {
  const TOOL = {
    name: "lookup",
    description: "Look up literal text in a catalog.",
    inputSchema: { type: "object", properties: { query: { type: "string" } }, required: ["query"] },
  };
  const TARGET: ScanTarget = { kind: "stdio", command: ["node", "stub-server.js"] };
  const CONFIG = validateConfig({ ...defaultConfig(), timeoutMs: 1000, maxCallsPerTool: 128 });

  function stubSession(text: string): ForgeSession {
    const client = {
      getServerCapabilities: () => ({ tools: { listChanged: false } }),
      getServerVersion: () => ({ name: "stub", version: "0.0.0" }),
      getProtocolEra: () => "legacy",
      getInstructions: () => undefined,
      request: async (message: { method: string }) => {
        if (message.method === "tools/list") return { tools: [TOOL] };
        if (message.method === "tools/call") return { content: [{ type: "text", text }] };
        throw new Error(`unexpected request: ${message.method}`);
      },
    } as unknown as Client;
    return { client, close: async () => {} };
  }

  it("no sql-injection finding for ordinary tool output", async () => {
    const report = await runScan(
      stubSession("Found 3 rows matching the lookup term."),
      TARGET,
      CONFIG,
    );
    const sqlFinding = report.results
      .filter((result) => result.meta.id === "sql-injection")
      .flatMap((result) => result.findings ?? []);
    expect(sqlFinding).toEqual([]);
  });

  it("no sql-injection finding when an error text mentions SQL words loosely", async () => {
    const report = await runScan(
      stubSession("Query note: 'syntax error at or near' is documented in the SQL manual."),
      TARGET,
      CONFIG,
    );
    const sqlFinding = report.results
      .filter((result) => result.meta.id === "sql-injection")
      .flatMap((result) => result.findings ?? []);
    expect(sqlFinding).toEqual([]);
  });
});
