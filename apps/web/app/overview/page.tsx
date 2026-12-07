import { DashboardOverview } from "../../components/overview/dashboard";
import { WorkspaceBoundary } from "../../components/workspace/session";
import { dashboardQuery } from "../../src/dashboard";

export const metadata = { title: "Security overview" };

export default async function Overview({ searchParams }: PageProps<"/overview">) {
  const { application_id, cursor } = await searchParams;
  const query = dashboardQuery(application_id, cursor);
  return <WorkspaceBoundary route="/overview" section="Overview" workspaceLanding="/overview">
    <DashboardOverview key={query.toString()} query={query.toString()} />
  </WorkspaceBoundary>;
}
