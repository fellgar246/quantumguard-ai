import type { Scan } from "../../src/scans";
import { RegistryCard } from "../workspace/records";

export function ScanCoverage({ report }: { report: NonNullable<Scan["report"]> }) {
  return <RegistryCard title="Coverage">
      <dl className="evidence-details">
        <div><dt>Files analyzed</dt><dd>{report.coverage.files_analyzed} of {report.coverage.files_eligible}</dd></div>
        <div><dt>Files skipped</dt><dd>{report.coverage.files_skipped}</dd></div>
        <div><dt>Traversal</dt><dd>{report.coverage.traversal_complete ? "Complete" : "Incomplete"}</dd></div>
        <div><dt>Observations</dt><dd>{report.evidence_count}</dd></div>
        <div><dt>Scanner version</dt><dd>{report.scanner_version}</dd></div>
        <div><dt>Processed manifest</dt><dd><code>{report.processed_manifest_digest}</code></dd></div>
      </dl>
      {report.warnings.length > 0 && <ul className="registry-list" aria-label="Coverage warnings">
        {report.warnings.map((warning) => <li key={warning.code}>{warning.code.replaceAll("_", " ")} · {warning.count}</li>)}
      </ul>}
    </RegistryCard>;
}
