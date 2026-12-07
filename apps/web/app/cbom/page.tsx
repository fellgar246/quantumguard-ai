import { CBOMHistory } from "../../components/cbom/history";
import { WorkspaceBoundary } from "../../components/workspace/session";
import { versionCursor, versionFilters } from "../../src/cbom";
import { scanIdPattern } from "../../src/scans";

export const metadata = { title: "CBOM explorer" };

export default async function CBOMPage({ searchParams }: PageProps<"/cbom">) {
  const { application_id, repository_id, cursor, focus_version } = await searchParams;
  const filters = versionFilters(application_id, repository_id);
  const focus = typeof focus_version === "string" && scanIdPattern.test(focus_version) ? focus_version : undefined;
  return <WorkspaceBoundary route="/cbom" section="CBOM explorer">
    <CBOMHistory initialApplication={filters.get("application_id") ?? ""} initialRepository={filters.get("repository_id") ?? ""}
      initialCursor={filters.has("application_id") ? versionCursor(cursor) : undefined} focusVersion={focus} />
  </WorkspaceBoundary>;
}
