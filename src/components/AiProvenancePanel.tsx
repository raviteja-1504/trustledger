"use client";
/**
 * Declared AI provenance for one scan (lib/aiProvenance.ts): what the PR's commits state about AI use, each statement
 * graded by whether GitHub verified the commit's signature. Shown next to -- and kept separate from -- the style estimate.
 */
import { toolLabel } from "@/lib/aiTools";
import { SOURCE_LABEL, STRENGTH_LABEL, type AiProvenance, type ProvenanceStrength } from "@/lib/aiProvenance";

const STRENGTH_STYLE: Record<ProvenanceStrength, string> = {
  verified: "text-emerald-700 bg-emerald-50 border-emerald-200",
  signed: "text-indigo-700 bg-indigo-50 border-indigo-200",
  declared: "text-amber-700 bg-amber-50 border-amber-200",
};

export function StrengthBadge({ strength }: { strength: ProvenanceStrength }) {
  return (
    <span className={`shrink-0 text-[10px] font-bold uppercase tracking-wide border rounded px-1.5 py-0.5 ${STRENGTH_STYLE[strength]}`}>
      {STRENGTH_LABEL[strength]}
    </span>
  );
}

export default function AiProvenancePanel({ provenance }: { provenance: AiProvenance }) {
  const p = provenance;
  return (
    <div className="animate-fade-up section-card p-5" data-testid="ai-provenance-panel">
      <div className="mb-4">
        <p className="font-bold text-gray-900 text-sm">Declared AI provenance</p>
        <p className="text-xs text-gray-400 mt-0.5">
          What this PR&apos;s commits state about AI use, checked against GitHub&apos;s commit signatures. Not a style guess.
        </p>
      </div>

      {p.ai_commits === 0 ? (
        <p className="text-xs text-gray-600" data-testid="ai-provenance-none">
          None of the {p.commits_examined} commit{p.commits_examined === 1 ? "" : "s"} examined declares AI use
          {p.human_declared_commits.length > 0 ? `, and ${p.human_declared_commits.length} explicitly declare${p.human_declared_commits.length === 1 ? "s" : ""} none (AI-Assisted: none)` : ""}.
          {" "}That does not prove no AI was used; the AI likelihood estimate is a separate signal.
        </p>
      ) : (
        <>
          <p className="text-xs text-gray-700 mb-3">
            {p.ai_commits} of {p.commits_examined} commit{p.commits_examined === 1 ? "" : "s"} declare AI use.
          </p>
          <div className="flex flex-wrap gap-2 mb-4">
            {p.tools.map(t => (
              <div key={t.tool} className="flex items-center gap-2 rounded-lg border border-gray-100 bg-gray-50 px-3 py-1.5">
                <span className="text-xs font-semibold text-gray-800">{toolLabel(t.tool)}</span>
                <span className="text-[11px] text-gray-500">{t.commits} commit{t.commits === 1 ? "" : "s"}</span>
                <StrengthBadge strength={t.strength} />
              </div>
            ))}
          </div>
          <div className="space-y-2 mb-4">
            {p.declarations.map(d => (
              <div key={`${d.sha}-${d.tool}`} className="flex items-start gap-3 rounded-lg border border-gray-100 px-3 py-2">
                <code className="shrink-0 text-[11px] font-mono text-gray-600 mt-0.5">{d.sha.slice(0, 7)}</code>
                <div className="min-w-0 flex-1">
                  <p className="text-xs font-semibold text-gray-800">{toolLabel(d.tool)}</p>
                  <p className="text-[11px] text-gray-500">
                    {d.sources.map(s => SOURCE_LABEL[s]).join(" · ")}
                    {d.files ? ` · ${d.files.length} file${d.files.length === 1 ? "" : "s"} in this PR` : ""}
                  </p>
                </div>
                <StrengthBadge strength={d.strength} />
              </div>
            ))}
          </div>
        </>
      )}

      {(p.commits_truncated || (p.ai_commits > 0 && !p.files_known)) && (
        <p className="text-[11px] text-amber-700 mb-3" data-testid="ai-provenance-partial">
          {p.commits_truncated ? `Only the first ${p.commits_examined} commits were examined. ` : ""}
          {p.ai_commits > 0 && !p.files_known ? "Some declaring commits' file lists couldn't be read." : ""}
        </p>
      )}

      <div className="rounded-xl border border-gray-100 bg-gray-50 px-4 py-3 text-[11px] text-gray-600 leading-relaxed">
        <b>Verified</b>: committed by the tool&apos;s own bot account, signature verified by GitHub. <b>Signed</b>: a
        declaration inside a commit whose signature GitHub verified. <b>Unsigned</b>: the same declaration in an unsigned
        commit; anyone with push access could have written it. Teams can declare explicitly with a commit trailer:
        {" "}<code className="font-mono">AI-Assisted: cursor</code> or <code className="font-mono">AI-Assisted: none</code>.
      </div>
    </div>
  );
}
