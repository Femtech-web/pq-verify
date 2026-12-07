import type { ReactNode } from 'react';

/** done: passed · refused: correctly rejected · failed: unexpected · pending: running */
export type StepStatus = 'done' | 'refused' | 'failed' | 'pending';

const labels: Record<StepStatus, string> = {
  done: 'Passed',
  refused: 'Rejected, as it should be',
  failed: 'Failed',
  pending: 'Checking',
};

export function Step({ status, title, children }: { status: StepStatus; title: string; children?: ReactNode }) {
  return (
    <li className={`check check-${status}`}>
      <span className="mark" role="img" aria-label={labels[status]} />
      <div>
        <p className="check-title">{title}</p>
        {children && <p className="check-note">{children}</p>}
      </div>
    </li>
  );
}
