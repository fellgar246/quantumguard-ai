export const defaultLimit = 25;
export const maxLimit = 100;

export function validLimit(value: string | null): number {
  return value === "50" ? 50 : value === String(maxLimit) ? maxLimit : defaultLimit;
}

export function pageWindow(total: number, limit: number, cursor: string | null) {
  const match = /^sample-(\d{1,5})$/.exec(cursor ?? "");
  const candidate = match ? Number(match[1]) : 0;
  const start = candidate < total && candidate % limit === 0 ? candidate : 0;
  return {
    start,
    end: Math.min(start + limit, total),
    previous: start > 0 ? `sample-${start - limit}` : null,
    next: start + limit < total ? `sample-${start + limit}` : null,
  };
}
