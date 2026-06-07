import React from 'react';

export default function GridOverlay() {
  return (
    <div
      className="fixed inset-0 pointer-events-none"
      style={{
        zIndex: 1,
        backgroundImage: `
          linear-gradient(rgba(255, 0, 64, 0.03) 1px, transparent 1px),
          linear-gradient(90deg, rgba(0, 64, 255, 0.03) 1px, transparent 1px)
        `,
        backgroundSize: '40px 40px',
        opacity: 0.5,
      }}
    />
  );
}
