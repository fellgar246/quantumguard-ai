import { notFound } from "next/navigation";
import { CBOMDetail } from "../../../components/cbom/detail";
import { WorkspaceBoundary } from "../../../components/workspace/session";
import { versionCursor, versionFilters } from "../../../src/cbom";
import { scanIdPattern } from "../../../src/scans";

export const metadata = { title: "CBOM version" };

export default async function CBOMVersionPage({ params, searchParams }: PageProps<"/cbom/[id]">) {
  const { id } = await params;
  if (!scanIdPattern.test(id)) notFound();
  const { application_id, repository_id, cursor } = await searchParams;
  const filters = versionFilters(application_id, repository_id);
  const historyCursor = filters.has("application_id") ? versionCursor(cursor) : undefined;
  if (historyCursor) filters.set("cursor", historyCursor);
  return <WorkspaceBoundary route="/cbom" section="CBOM explorer">
    <CBOMDetail key={id} id={id} historyQuery={filters.toString()} />
  </WorkspaceBoundary>;
}
