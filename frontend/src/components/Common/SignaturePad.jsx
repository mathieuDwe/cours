import React, { useRef, useEffect, useState, useCallback } from 'react';
import { Trash2, PenTool } from 'lucide-react';

/**
 * SignaturePad — composant de dessin de signature (souris + tactile).
 *
 * Props:
 *   value      : string | null — dataURL existant à charger
 *   onChange   : (dataURL: string | null) => void
 *   height     : number — hauteur du canvas en px (defaut 150)
 *   readOnly   : boolean — si true, désactive le dessin
 *   label      : string — texte au-dessus du pad
 */
export default function SignaturePad({ value, onChange, height = 150, readOnly = false, label = 'Signature' }) {
  const canvasRef = useRef(null);
  const [isDrawing, setIsDrawing] = useState(false);
  const [hasContent, setHasContent] = useState(false);
  const lastPoint = useRef(null);

  // Initialiser ou charger une signature existante
  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    ctx.strokeStyle = '#00ff41';
    ctx.lineWidth = 2;
    ctx.lineCap = 'round';
    ctx.lineJoin = 'round';
    ctx.fillStyle = '#000000';
    ctx.fillRect(0, 0, canvas.width, canvas.height);

    if (value) {
      const img = new Image();
      img.onload = () => {
        ctx.drawImage(img, 0, 0);
        setHasContent(true);
      };
      img.src = value;
    } else {
      setHasContent(false);
    }
  }, [value]);

  // Dessiner une ligne entre deux points
  const drawLine = useCallback((from, to) => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    ctx.beginPath();
    ctx.moveTo(from.x, from.y);
    ctx.lineTo(to.x, to.y);
    ctx.stroke();
  }, []);

  // Obtenir la position relative au canvas
  const getPos = (e) => {
    const canvas = canvasRef.current;
    if (!canvas) return { x: 0, y: 0 };
    const rect = canvas.getBoundingClientRect();
    const scaleX = canvas.width / rect.width;
    const scaleY = canvas.height / rect.height;
    const clientX = e.touches ? e.touches[0].clientX : e.clientX;
    const clientY = e.touches ? e.touches[0].clientY : e.clientY;
    return {
      x: (clientX - rect.left) * scaleX,
      y: (clientY - rect.top) * scaleY,
    };
  };

  const handlePointerDown = (e) => {
    if (readOnly) return;
    e.preventDefault();
    const pos = getPos(e);
    lastPoint.current = pos;
    setIsDrawing(true);
    // Point unique
    const canvas = canvasRef.current;
    if (canvas) {
      const ctx = canvas.getContext('2d');
      ctx.beginPath();
      ctx.arc(pos.x, pos.y, 1, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
    }
    setHasContent(true);
  };

  const handlePointerMove = (e) => {
    if (!isDrawing || readOnly) return;
    e.preventDefault();
    const pos = getPos(e);
    if (lastPoint.current) {
      drawLine(lastPoint.current, pos);
    }
    lastPoint.current = pos;
    setHasContent(true);
  };

  const handlePointerUp = (e) => {
    if (!isDrawing || readOnly) return;
    e.preventDefault();
    setIsDrawing(false);
    lastPoint.current = null;
    // Sauvegarder en base64
    if (onChange && canvasRef.current) {
      onChange(canvasRef.current.toDataURL('image/png'));
    }
  };

  const handleClear = () => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    ctx.fillStyle = '#000000';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    setHasContent(false);
    if (onChange) onChange(null);
  };

  return (
    <div className="space-y-1.5">
      {label && (
        <label className="text-[10px] font-semibold uppercase tracking-wider text-[#606060] flex items-center gap-1.5">
          <PenTool className="h-3 w-3" />
          {label}
        </label>
      )}
      <div className="relative rounded border border-[rgba(255,0,64,0.2)] bg-black overflow-hidden">
        <canvas
          ref={canvasRef}
          width={600}
          height={height}
          onMouseDown={handlePointerDown}
          onMouseMove={handlePointerMove}
          onMouseUp={handlePointerUp}
          onMouseLeave={handlePointerUp}
          onTouchStart={handlePointerDown}
          onTouchMove={handlePointerMove}
          onTouchEnd={handlePointerUp}
          className="w-full cursor-crosshair touch-none"
          style={{ minHeight: `${height}px` }}
        />
        {!hasContent && !readOnly && (
          <div className="absolute inset-0 flex items-center justify-center pointer-events-none">
            <span className="text-[#303030] text-xs font-mono tracking-wider">Signez ici</span>
          </div>
        )}
      </div>
      {!readOnly && (
        <button
          type="button"
          onClick={handleClear}
          className="flex items-center gap-1.5 text-[10px] text-[#606060] hover:text-[#ff0040] transition-colors"
          disabled={!hasContent}
        >
          <Trash2 className="h-3 w-3" />
          Effacer la signature
        </button>
      )}
      {readOnly && hasContent && (
        <p className="text-[9px] text-[#606060] font-mono">
          Signature enregistrée le {new Date().toLocaleDateString('fr-FR')}
        </p>
      )}
    </div>
  );
}
