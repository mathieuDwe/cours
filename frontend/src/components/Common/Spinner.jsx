import React from 'react';

export default function Spinner({
  size = 'md',
  color = 'cyan',
  className = '',
  label,
  ...props
}) {
  const sizeMap = { sm: 'h-3.5 w-3.5', md: 'h-5 w-5', lg: 'h-8 w-8', xl: 'h-12 w-12' };
  const colorMap = {
    cyan: 'text-[#667eea]',
    purple: 'text-[#764ba2]',
    emerald: 'text-[#11998e]',
    amber: 'text-[#f093fb]',
    rose: 'text-[#f5576c]',
    white: 'text-white',
    slate: 'text-[#666]',
  };

  return (
    <div className="flex items-center gap-2.5">
      <svg className={`animate-spin ${sizeMap[size] || sizeMap.md} ${colorMap[color] || colorMap.cyan} ${className}`} viewBox="0 0 24 24" {...props}>
        <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" fill="none" />
        <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
      </svg>
      {label && <span className="text-xs font-mono text-[#666]">{label}</span>}
    </div>
  );
}
