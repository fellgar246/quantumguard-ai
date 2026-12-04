import { Badge } from "../ui/primitives";
import { describeStatus } from "../../src/status";

export function StatusBadge({ status }: { status: unknown }) {
  const { label, tone } = describeStatus(status);
  return <Badge className={`tone-${tone}`}>{label}</Badge>;
}
