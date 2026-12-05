import { ScanHistory } from "../../components/scans/history";
import { WorkspaceBoundary } from "../../components/workspace/session";
import { scanHistoryQuery, scanIdPattern } from "../../src/scans";

export const metadata = { title: "Scans" };

export default async function ScansPage({ searchParams }: PageProps<"/scans">) {
  const { application_id, status, focus_scan } = await searchParams;
  const filters = scanHistoryQuery(application_id, status);
  const focusScan = typeof focus_scan === "string" && scanIdPattern.test(focus_scan) ? focus_scan : "";
  return <WorkspaceBoundary route="/scans" section="Scans"><ScanHistory
    initialApplication={filters.get("application_id") ?? ""}
    initialStatus={filters.get("status") ?? ""} focusScan={focusScan} /></WorkspaceBoundary>;
}
