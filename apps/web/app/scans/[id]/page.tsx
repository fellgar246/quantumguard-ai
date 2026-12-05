import { notFound } from "next/navigation";
import { ScanDetail } from "../../../components/scans/detail";
import { WorkspaceBoundary } from "../../../components/workspace/session";
import { scanHistoryQuery, scanIdPattern } from "../../../src/scans";

export const metadata = { title: "Scan details" };

export default async function ScanPage({ params, searchParams }: PageProps<"/scans/[id]">) {
  const { id } = await params;
  if (!scanIdPattern.test(id)) notFound();
  const { application_id, status } = await searchParams;
  const filters = scanHistoryQuery(application_id, status);
  filters.set("focus_scan", id);
  return <WorkspaceBoundary route="/scans" section="Scans">
    <ScanDetail key={id} id={id} historyHref={`/scans?${filters}`} />
  </WorkspaceBoundary>;
}
