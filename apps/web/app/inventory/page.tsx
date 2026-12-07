import { InventoryView } from "../../components/inventory/view";
import { WorkspaceBoundary } from "../../components/workspace/session";
import { scanIdPattern } from "../../src/scans";

export const metadata = { title: "Crypto inventory" };

export default async function InventoryPage({ searchParams }: PageProps<"/inventory">) {
  const { application_id, scan_id } = await searchParams;
  const application = typeof application_id === "string" && scanIdPattern.test(application_id) ? application_id : "";
  const scan = application && typeof scan_id === "string" && scanIdPattern.test(scan_id) ? scan_id : "";
  return <WorkspaceBoundary route="/inventory" section="Crypto inventory" workspaceLanding="/inventory">
    <InventoryView key={`${application}/${scan}`} initialApplication={application} initialScan={scan} />
  </WorkspaceBoundary>;
}
