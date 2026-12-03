import type { Metadata } from "next";
import { SitePage, Section, Card, CYAN, EMERALD, AMBER } from "@/components/marketing/Site";
import ScanClient from "./ScanClient";

export const metadata: Metadata = {
  title: "Scan a public repository — TrustLedger",
  description: "Paste any public GitHub repository and see what a TrustLedger pull-request check would find: vulnerabilities with their source-to-sink traces, the merge decision, and how much of the code looks AI-written. No account needed.",
};

export default function ScanPage() {
  return (
    <SitePage active="/scan" eyebrow="Free · no account · public repositories" title="Scan a public repository in under a minute"
      lede={<>Paste a GitHub repository and see what TrustLedger would flag on a pull request: real source-to-sink traces, the merge decision, and how much of the code looks AI-written. We read the code as text and never run it, and nothing is stored.</>}>
      <Section>
        <ScanClient />
      </Section>
      <Section title="What this is, and what it is not" tone="surface">
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <Card accent={EMERALD}>
            <p className="font-bold text-white mb-1.5">The real engine</p>
            <p className="text-sm text-white/65">The same scanner that checks pull requests: the language engines, cross-file data flow, and the AI-provenance signals.</p>
          </Card>
          <Card accent={AMBER}>
            <p className="font-bold text-white mb-1.5">A sample, not an audit</p>
            <p className="text-sm text-white/65">To stay fast, large repositories are sampled: the files attackers reach first (routes, auth, data access). Tests, dependencies and generated code are skipped. Treat findings as leads to verify, as with any scanner.</p>
          </Card>
          <Card accent={CYAN}>
            <p className="font-bold text-white mb-1.5">Your code stays yours</p>
            <p className="text-sm text-white/65">Only public repositories can be scanned here, with no credentials. Nothing is stored; a result is kept in memory for a few minutes so a shared link opens quickly.</p>
          </Card>
        </div>
      </Section>
    </SitePage>
  );
}
