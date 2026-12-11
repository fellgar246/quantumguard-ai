import { notFound } from "next/navigation";
import { ApprovalDetail } from "../../../components/governance/review";
import { WorkspaceBoundary } from "../../../components/workspace/session";
import { approvalFilter } from "../../../src/approvals";
import { scanIdPattern } from "../../../src/scans";

export const metadata = { title: "Approval review" };

export default async function ApprovalReviewPage({ params, searchParams }: PageProps<"/approvals/[id]">) {
  const { id } = await params;
  const { from } = await searchParams;
  if (!scanIdPattern.test(id)) notFound();
  return <WorkspaceBoundary route="/approvals" section="Approvals" workspaceLanding="/approvals" restoreLocation>
    <ApprovalDetail key={id} id={id} from={approvalFilter(from)} />
  </WorkspaceBoundary>;
}
