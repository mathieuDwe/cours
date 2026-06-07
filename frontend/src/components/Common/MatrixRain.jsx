import React, { useEffect, useRef } from 'react';

const CHAR_SET = 'アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモヤユヨラリルレロワヲン0123456789ABCDEF<>/{}[]|&^%$#@!';

export default function MatrixRain({ color = '#ff0040', secondaryColor = '#0040ff', density = 60, speed = 0.5 }) {
  const canvasRef = useRef(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;

    const ctx = canvas.getContext('2d');
    let animId;
    let drops = [];

    const resize = () => {
      canvas.width = window.innerWidth;
      canvas.height = window.innerHeight;
      const cols = Math.floor(canvas.width / 14);
      drops = Array(cols).fill(0).map(() => Math.random() * -canvas.height * 0.5);
    };

    resize();
    window.addEventListener('resize', resize);

    const draw = () => {
      ctx.fillStyle = 'rgba(10, 10, 10, 0.05)';
      ctx.fillRect(0, 0, canvas.width, canvas.height);

      ctx.font = '14px "JetBrains Mono", monospace';

      for (let i = 0; i < drops.length; i += 1) {
        if (Math.random() > 0.3 / speed) continue;

        const char = CHAR_SET[Math.floor(Math.random() * CHAR_SET.length)];
        const x = i * 14;
        const y = drops[i];

        // Head of the drop - bright color
        ctx.fillStyle = y > 0 ? secondaryColor : color;
        ctx.shadowBlur = y > 0 ? 15 : 8;
        ctx.shadowColor = y > 0 ? secondaryColor : color;
        ctx.fillText(char, x, y);

        // Trail - fading
        for (let t = 1; t < 8; t++) {
          const trailY = y - t * 16;
          if (trailY < 0) break;
          const trailChar = CHAR_SET[Math.floor(Math.random() * CHAR_SET.length)];
          const alpha = Math.max(0, 0.3 - t * 0.04);
          ctx.fillStyle = `rgba(255, 255, 255, ${alpha * 0.3})`;
          ctx.shadowBlur = 0;
          ctx.fillText(trailChar, x, trailY);
        }

        drops[i] += 16;

        if (drops[i] > canvas.height + 50 && Math.random() > 0.98) {
          drops[i] = -Math.random() * canvas.height * 0.5;
        }
      }

      animId = requestAnimationFrame(draw);
    };

    draw();

    return () => {
      cancelAnimationFrame(animId);
      window.removeEventListener('resize', resize);
    };
  }, [color, secondaryColor, density, speed]);

  return (
    <canvas
      ref={canvasRef}
      className="fixed inset-0 pointer-events-none"
      style={{
        zIndex: 0,
        opacity: 0.6,
        mixBlendMode: 'screen',
      }}
    />
  );
}
