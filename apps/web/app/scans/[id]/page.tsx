import { notFound } from "next/navigation";
import { ScanDetail } from "../../../components/scans/detail";
import { WorkspaceBoundary } from "../../../components/workspace/session";
import { assetIdPattern, scanHistoryQuery, scanIdPattern } from "../../../src/scans";

export const metadata = { title: "Scan details" };

export default async function ScanPage({ params, searchParams }: PageProps<"/scans/[id]">) {
  const { id } = await params;
  if (!scanIdPattern.test(id)) notFound();
  const { application_id, status, asset_id } = await searchParams;
  const initialAsset = typeof asset_id === "string" && assetIdPattern.test(asset_id) ? asset_id : undefined;
  const filters = scanHistoryQuery(application_id, status);
  filters.set("focus_scan", id);
  return <WorkspaceBoundary route="/scans" section="Scans">
    <ScanDetail key={`${id}/${initialAsset ?? ""}`} id={id} historyHref={`/scans?${filters}`} initialAsset={initialAsset} />
  </WorkspaceBoundary>;
}
