import { runScan } from "@/lib/scanner";

// Kotlin Multiplatform / Gradle source sets (jvmTest, commonTest, androidTest ...) hold tests, not shipped code.

const scan = (path: string) => runScan({ repo: "a/b", pr_number: 1, commit_sha: "x", files: [{ path, content: `package a\n\nobject Creds {\n    const val BASE_64_CREDENTIALS = "am9lOnNlY3JldHBhc3N3b3Jk"\n}\n` }] }).files[0] as any;

describe("Kotlin source-set test directories", () => {
  it.each(["okhttp/src/jvmTest/kotlin/a/Creds.kt", "lib/src/commonTest/kotlin/a/Creds.kt", "app/src/androidTest/java/a/Creds.kt"])("%s is classified as test code", p => {
    const f = scan(p);
    expect((f.indicators as any[]).filter(i => i.codeCategory && i.codeCategory !== "test_code").length).toBe(0);
  });
  it("a main source set is still application code", () => {
    const f = scan("okhttp/src/commonMain/kotlin/a/Creds.kt");
    expect((f.indicators as any[]).some(i => i.id === "hardcoded-secret")).toBe(true);
    expect((f.indicators as any[]).some(i => i.codeCategory === "application")).toBe(true);
  });
});
