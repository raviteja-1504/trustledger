import { runScan } from "@/lib/scanner";
import { ensureTaintEngines } from "@/lib/engineWarmup";

// A member function, a virtual call through a base-class pointer, and a method that returns input -- each defined in
// another file of the batch -- are followed by class, not by bare name.

beforeAll(async () => { await ensureTaintEngines(120000); }, 150000);

type F = [string, string];
const hits = (files: F[]): string[] =>
  runScan({ repo: "a/b", pr_number: 1, commit_sha: "x", files: files.map(([path, content]) => ({ path, content })) })
    .files.flatMap(f => (f.indicators as any[]).filter(i => i.id === "command-injection" && i.line != null && i.severity !== "info" && i.sourceExpr != null).map(() => f.file_path));

const runnerH: F = ["src/runner.h", `#pragma once\nclass Runner {\npublic:\n    void run(const char* cmd);\n};\n`];
const runnerCpp: F = ["src/runner.cpp", `#include "runner.h"\n#include <cstdlib>\nvoid Runner::run(const char* cmd) {\n    system(cmd);\n}\n`];
const mainCpp = (call: string): F => ["src/main.cpp", `#include "runner.h"\nint main(int argc, char** argv) {\n    Runner r;\n    ${call}\n    return 0;\n}\n`];

describe("C++ member function in another file", () => {
  it("input passed to it reaches its shell call", () => {
    expect(hits([runnerH, runnerCpp, mainCpp("r.run(argv[1]);")])).toContain("src/main.cpp");
  });
  it("a constant does not", () => {
    expect(hits([runnerH, runnerCpp, mainCpp('r.run("ls");')])).toEqual([]);
  });
});

const baseH: F = ["src/base.h", `#pragma once\nclass Base {\npublic:\n    virtual ~Base() {}\n    virtual void run(const char* cmd) = 0;\n};\n`];
const derivedH: F = ["src/derived.h", `#pragma once\n#include "base.h"\nclass Derived : public Base {\npublic:\n    void run(const char* cmd) override;\n};\n`];
const derivedCpp: F = ["src/derived.cpp", `#include "derived.h"\n#include <cstdlib>\nvoid Derived::run(const char* cmd) {\n    system(cmd);\n}\n`];

describe("C++ virtual call through a base pointer, override in another file", () => {
  const main = (arg: string): F => ["src/main.cpp", `#include "derived.h"\nvoid handle(Base* b, const char* in) {\n    b->run(in);\n}\nint main(int argc, char** argv) {\n    Derived d;\n    handle(&d, ${arg});\n    return 0;\n}\n`];
  it("input reaches the override", () => {
    expect(hits([baseH, derivedH, derivedCpp, main("argv[1]")]).length).toBeGreaterThan(0);
  });
  it("a constant does not", () => {
    expect(hits([baseH, derivedH, derivedCpp, main('"ls"')])).toEqual([]);
  });
});

describe("C++ method that returns input, in another file", () => {
  const srcH: F = ["src/src.h", `#pragma once\nclass Src {\npublic:\n    const char* cmd(int argc, char** argv);\n};\n`];
  const srcCpp: F = ["src/src.cpp", `#include "src.h"\nconst char* Src::cmd(int argc, char** argv) {\n    return argv[1];\n}\n`];
  it("its result is input at the call", () => {
    const main: F = ["src/main.cpp", `#include "src.h"\n#include <cstdlib>\nint main(int argc, char** argv) {\n    Src s;\n    system(s.cmd(argc, argv));\n    return 0;\n}\n`];
    expect(hits([srcH, srcCpp, main])).toContain("src/main.cpp");
  });
  it("a method returning a constant is not", () => {
    const k: F = ["src/src.cpp", `#include "src.h"\nconst char* Src::cmd(int argc, char** argv) {\n    return "ls";\n}\n`];
    const main: F = ["src/main.cpp", `#include "src.h"\n#include <cstdlib>\nint main(int argc, char** argv) {\n    Src s;\n    system(s.cmd(argc, argv));\n    return 0;\n}\n`];
    expect(hits([srcH, k, main])).toEqual([]);
  });
});
