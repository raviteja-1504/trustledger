import { runScan } from "@/lib/scanner";

// A dynamic shell command in a build/task-runner script is run by the operator, not by a remote party.

const flagged = (path: string, content: string) =>
  (runScan({ repo: "a/b", pr_number: 1, commit_sha: "x", files: [{ path, content }] }).files[0].risk_indicators ?? []).includes("command-injection");

const TASK = `var exec = require("child_process").exec;
module.exports = function (grunt) {
  grunt.registerTask("db-reset", function (arg) {
    var env = process.env.NODE_ENV || arg || "development";
    exec("NODE_ENV=" + env + " node artifacts/db-reset.js", function () {});
  });
};`;

describe("command injection in task-runner scripts", () => {
  it("is not reported for a Gruntfile or gulpfile", () => {
    expect(flagged("Gruntfile.js", TASK)).toBe(false);
    expect(flagged("tools/gulpfile.js", TASK)).toBe(false);
  });
  it("is still reported for the same code in an application file", () => {
    expect(flagged("app/routes/reset.js", TASK)).toBe(true);
  });
  it("is still reported when a task-runner-named file reads web request input", () => {
    expect(flagged("webpack.config.js", `${TASK}\nvar app = require("express")();`)).toBe(true);
  });
});
