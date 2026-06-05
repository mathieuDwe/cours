import React from 'react';

export default function Button({
  children,
  variant = 'default',
  size = 'md',
  disabled = false,
  loading = false,
  onClick,
  className = '',
  type = 'button',
  ...props
}) {
  const baseClasses = 'relative inline-flex items-center justify-center gap-2.5 rounded-xl text-sm font-bold tracking-wider transition-all duration-300 overflow-hidden group';

  const variantClasses = {
    default: 'bg-[#f8f9fa] hover:bg-[#e9ecef] text-[#333] border border-[#dee2e6] active:scale-[0.98]',
    primary: 'bg-gradient-to-r from-[#667eea] to-[#764ba2] text-white hover:shadow-lg active:scale-[0.98]',
    success: 'bg-gradient-to-r from-[#11998e] to-[#38ef7d] text-white hover:shadow-lg active:scale-[0.98]',
    warning: 'bg-gradient-to-r from-[#f093fb] to-[#f5576c] text-white hover:shadow-lg active:scale-[0.98]',
    danger: 'bg-[#dc3545] hover:bg-[#b12a2a] text-white active:scale-[0.98]',
    purple: 'bg-gradient-to-r from-[#667eea] to-[#764ba2] text-white hover:shadow-lg active:scale-[0.98]',
    ghost: 'bg-transparent hover:bg-[#f8f9fa] text-[#666] border border-[#dee2e6] active:scale-[0.98]',
  };

  const sizeClasses = {
    sm: 'px-3 py-1.5 text-xs',
    md: 'px-4 py-2.5 text-sm',
    lg: 'px-6 py-3.5 text-sm',
  };

  const disabledClasses = disabled || loading ? 'opacity-40 cursor-not-allowed pointer-events-none' : '';

  return (
    <button
      type={type}
      onClick={onClick}
      disabled={disabled || loading}
      className={`${baseClasses} ${variantClasses[variant] || variantClasses.default} ${sizeClasses[size] || sizeClasses.md} ${disabledClasses} ${className}`}
      {...props}
    >
      {loading && (
        <svg className="animate-spin h-4 w-4" viewBox="0 0 24 24" fill="none">
          <circle className="opacity-25" cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="4" />
          <path className="opacity-75" fill="currentColor" d="M4 12a8 8 0 018-8V0C5.373 0 0 5.373 0 12h4z" />
        </svg>
      )}
      {!loading && <div className="absolute inset-0 bg-black/[0.03] opacity-0 group-hover:opacity-100 transition-opacity duration-300 pointer-events-none" />}
      {children}
    </button>
  );
}
