import React from 'react';

export default function Input({
  label,
  value,
  onChange,
  placeholder,
  type = 'text',
  variant = 'default',
  className = '',
  ...props
}) {
  const variantClasses = {
    default: 'custom-input',
    host: 'host-input',
    ports: 'ports-input',
  };

  const inputClasses = `mt-1.5 w-full ${variantClasses[variant] || variantClasses.default}`;

  return (
    <div className={className}>
      {label && (
        <label className="text-[10px] font-semibold text-[#1e3c72] uppercase tracking-[0.15em]">
          {label}
        </label>
      )}
      <input
        type={type}
        value={value}
        onChange={onChange}
        placeholder={placeholder}
        className={inputClasses}
        {...props}
      />
    </div>
  );
}
