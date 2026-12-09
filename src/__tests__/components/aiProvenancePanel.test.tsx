import { render, screen } from "@testing-library/react";
import AiProvenancePanel from "@/components/AiProvenancePanel";
import { buildAiProvenance } from "@/lib/aiProvenance";

describe("AiProvenancePanel", () => {
  it("lists each declaration with its tool, commit, sources and grade", () => {
    const p = buildAiProvenance([
      { sha: "abcdef1234", message: "x", author_login: "copilot-swe-agent[bot]", author_type: "Bot", verified: true },
      { sha: "1234567890", message: "y\n\nCo-authored-by: Cursor <c@c>" },
      { sha: "9999999999", message: "z" },
    ], { commitFiles: new Map([["abcdef1234", ["a.ts", "b.ts"]], ["1234567890", ["c.ts"]]]) });
    render(<AiProvenancePanel provenance={p} />);
    expect(screen.getByText("2 of 3 commits declare AI use.")).toBeInTheDocument();
    expect(screen.getByText("abcdef1")).toBeInTheDocument();
    expect(screen.getAllByText("GitHub Copilot").length).toBeGreaterThan(0);
    expect(screen.getByText(/authored by the tool's bot account · 2 files in this PR/)).toBeInTheDocument();
    expect(screen.getAllByText("Verified bot commit").length).toBeGreaterThan(0);
    expect(screen.getAllByText("Unsigned declaration").length).toBeGreaterThan(0);
    expect(screen.queryByTestId("ai-provenance-partial")).toBeNull();
  });

  it("no declarations: says so without claiming no AI was used", () => {
    const p = buildAiProvenance([{ sha: "a", message: "AI-Assisted: none" }, { sha: "b", message: "plain" }]);
    render(<AiProvenancePanel provenance={p} />);
    const none = screen.getByTestId("ai-provenance-none");
    expect(none).toHaveTextContent("None of the 2 commits examined declares AI use, and 1 explicitly declares none");
    expect(none).toHaveTextContent("does not prove no AI was used");
  });

  it("flags a truncated commit list and unread file lists", () => {
    const p = buildAiProvenance([{ sha: "a", message: "AI-Assisted: claude" }], { truncated: true });
    render(<AiProvenancePanel provenance={p} />);
    expect(screen.getByTestId("ai-provenance-partial")).toHaveTextContent("Only the first 1 commits were examined. Some declaring commits' file lists couldn't be read.");
  });
});
