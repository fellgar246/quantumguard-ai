import { Button } from "./primitives";

export function CursorPagination({ start, end, total, previous, next, onCursorChange }: {
  start: number; end: number; total: number; previous: string | null; next: string | null;
  onCursorChange: (cursor: string) => void;
}) {
  return (
    <nav className="pagination" aria-label="Evidence pagination">
      <span aria-live="polite">{total ? `${start + 1}–${end} of ${total} records` : "0 matching records"}</span>
      <div>
        <Button disabled={previous === null} onClick={() => { if (previous !== null) onCursorChange(previous); }}>
          Previous
        </Button>
        <Button disabled={next === null} onClick={() => { if (next !== null) onCursorChange(next); }}>
          Next
        </Button>
      </div>
    </nav>
  );
}
