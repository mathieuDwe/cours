import React from 'react';

export default function DataStream({ count = 12 }) {
  const streams = Array.from({ length: count }, (_, i) => ({
    id: i,
    left: Math.random() * 100,
    delay: Math.random() * 8,
    duration: 3 + Math.random() * 4,
    height: 20 + Math.random() * 60,
    color: i % 2 === 0 ? '#001a4d' : '#0040ff',
  }));

  return (
    <div className="fixed inset-0 pointer-events-none overflow-hidden" style={{ zIndex: 1, opacity: 0.15 }}>
      {streams.map((s) => (
        <div
          key={s.id}
          className="absolute top-0 w-px"
          style={{
            left: `${s.left}%`,
            height: `${s.height}%`,
            background: `linear-gradient(to bottom, transparent, ${s.color}, transparent)`,
            animation: `dataStream ${s.duration}s linear ${s.delay}s infinite`,
            opacity: 0.3 + Math.random() * 0.4,
          }}
        />
      ))}
    </div>
  );
}
