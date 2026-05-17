'use client';

import { useState } from 'react';
import { ChevronLeft, ChevronRight } from 'lucide-react';

interface PaginationProps {
  page: number;
  totalPages: number;
  totalCount: number;
  perPage: number;
  onPageChange: (page: number) => void;
  onPerPageChange: (perPage: number) => void;
}

function getPageNumbers(current: number, total: number): (number | '...')[] {
  if (total <= 7) return Array.from({ length: total }, (_, i) => i + 1);

  const pages: (number | '...')[] = [1];

  if (current > 3) pages.push('...');

  const start = Math.max(2, current - 1);
  const end = Math.min(total - 1, current + 1);
  for (let i = start; i <= end; i++) pages.push(i);

  if (current < total - 2) pages.push('...');

  pages.push(total);
  return pages;
}

export default function Pagination({
  page,
  totalPages,
  totalCount,
  perPage,
  onPageChange,
  onPerPageChange,
}: PaginationProps) {
  const [jumpInput, setJumpInput] = useState('');

  const pageNumbers = getPageNumbers(page, totalPages);

  const handleJump = () => {
    const n = parseInt(jumpInput, 10);
    if (n >= 1 && n <= totalPages) {
      onPageChange(n);
      setJumpInput('');
    }
  };

  return (
    <div className="flex items-center justify-between">
      <div className="flex items-center gap-2 text-xs text-gray-400">
        <span>
          共 <b className="text-white">{totalCount}</b> 条，<b className="text-white">{totalPages}</b> 页
        </span>
        <span className="text-gray-600">|</span>
        <div className="flex items-center gap-1">
          <span>每页</span>
          <select
            value={perPage}
            onChange={(e) => onPerPageChange(Number(e.target.value))}
            className="px-1.5 py-0.5 bg-dark-card border border-dark-border rounded text-white text-xs focus:outline-none focus:border-primary cursor-pointer"
          >
            {[10, 20, 50, 100].map((n) => (
              <option key={n} value={n}>{n} 条</option>
            ))}
          </select>
        </div>
      </div>

      <div className="flex items-center gap-1">
        <button
          onClick={() => onPageChange(Math.max(1, page - 1))}
          disabled={page <= 1}
          className="p-1.5 text-gray-400 hover:text-white hover:bg-dark-hover rounded transition-colors disabled:opacity-30"
        >
          <ChevronLeft className="w-4 h-4" />
        </button>

        {pageNumbers.map((p, i) =>
          p === '...' ? (
            <span key={`dots-${i}`} className="w-6 text-center text-gray-500 text-xs">...</span>
          ) : (
            <button
              key={p}
              onClick={() => onPageChange(p)}
              className={`min-w-[28px] h-7 px-1 rounded text-xs font-medium transition-colors ${
                p === page
                  ? 'bg-primary text-white'
                  : 'text-gray-400 hover:text-white hover:bg-dark-hover'
              }`}
            >
              {p}
            </button>
          )
        )}

        <button
          onClick={() => onPageChange(page + 1)}
          disabled={page >= totalPages}
          className="p-1.5 text-gray-400 hover:text-white hover:bg-dark-hover rounded transition-colors disabled:opacity-30"
        >
          <ChevronRight className="w-4 h-4" />
        </button>

        <span className="text-gray-600 mx-0.5">|</span>

        <span className="text-xs text-gray-400">跳至</span>
        <input
          type="number"
          min={1}
          max={totalPages}
          value={jumpInput}
          onChange={(e) => setJumpInput(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && handleJump()}
          placeholder="页"
          className="w-10 px-1 py-0.5 bg-dark-card border border-dark-border rounded text-white text-center text-xs focus:outline-none focus:border-primary"
        />
        <button
          onClick={handleJump}
          className="px-1.5 py-0.5 text-xs text-gray-400 hover:text-white hover:bg-dark-hover rounded transition-colors"
        >
          GO
        </button>
      </div>
    </div>
  );
}
