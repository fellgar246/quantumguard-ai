import { ApprovalQueue } from "../../components/governance/queue";
import { WorkspaceBoundary } from "../../components/workspace/session";
import { approvalFilter } from "../../src/approvals";
import { scanIdPattern } from "../../src/scans";

export const metadata = { title: "Approvals" };

export default async function ApprovalsPage({ searchParams }: PageProps<"/approvals">) {
  const { status, focus } = await searchParams;
  const focusApproval = typeof focus === "string" && scanIdPattern.test(focus) ? focus : "";
  const initialStatus = approvalFilter(status);
  return <WorkspaceBoundary route="/approvals" section="Approvals" workspaceLanding="/approvals">
    <ApprovalQueue key={`${initialStatus}/${focusApproval}`} initialStatus={initialStatus} focusApproval={focusApproval} />
  </WorkspaceBoundary>;
}
