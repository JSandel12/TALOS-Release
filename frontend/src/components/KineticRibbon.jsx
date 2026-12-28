import React, { useEffect, useRef } from 'react';

/**
 * Kinetic Loop Moiré 3D Harmonic Mesh.
 * HiDPI-scaled interactive ribbon with smooth pointer damping and optional alert tint.
 */
export default function KineticRibbon({
  size = 190,
  isLogo = false,
  alertPulse = false,
  strokeColor = 'rgba(255, 255, 255, 0.88)',
}) {
  const canvasRef = useRef(null);
  const alertRef = useRef(alertPulse);
  alertRef.current = alertPulse;

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    const dpr = Math.min(window.devicePixelRatio || 1, 2);

    canvas.width = Math.round(size * dpr);
    canvas.height = Math.round(size * dpr);
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    let rafId;
    let time = 0;
    let mouseX = 0.5;
    let mouseY = 0.5;
    let targetX = 0.5;
    let targetY = 0.5;

    const scale = size / 200;
    const totalLines = isLogo ? 72 : 150;
    const innerRadius = 42 * scale;
    const outerRadius = 90 * scale;
    const lineWidth = isLogo ? 0.9 : 1.1 * Math.max(0.85, scale);

    const onMove = (e) => {
      if (isLogo) return;
      const rect = canvas.getBoundingClientRect();
      const x = (e.clientX - rect.left) / rect.width;
      const y = (e.clientY - rect.top) / rect.height;
      if (x >= -0.35 && x <= 1.35 && y >= -0.35 && y <= 1.35) {
        targetX = Math.max(0, Math.min(1, x));
        targetY = Math.max(0, Math.min(1, y));
      }
    };

    if (!isLogo) {
      window.addEventListener('mousemove', onMove, { passive: true });
    }

    const draw = () => {
      mouseX += (targetX - mouseX) * 0.08;
      mouseY += (targetY - mouseY) * 0.08;

      ctx.clearRect(0, 0, size, size);
      ctx.lineWidth = lineWidth;
      ctx.strokeStyle = alertRef.current ? 'rgba(255, 51, 75, 0.92)' : strokeColor;

      const cx = size / 2;
      const cy = size / 2;
      time += isLogo ? 0.02 : 0.012 + mouseY * 0.014;

      for (let i = 0; i < totalLines; i++) {
        const angle = (i / totalLines) * Math.PI * 2;
        const twist = Math.sin(angle * 2 + time) * (26 * (mouseX + 0.22));
        const wave = Math.cos(angle * 3 - time) * (8.5 * scale);

        const x1 = cx + Math.cos(angle) * (innerRadius + wave);
        const y1 = cy + Math.sin(angle) * (innerRadius + wave);

        const x2 = cx + Math.cos(angle + twist * 0.011) * (outerRadius + wave);
        const y2 = cy + Math.sin(angle + twist * 0.011) * (outerRadius + wave);

        ctx.beginPath();
        ctx.moveTo(x1, y1);
        ctx.lineTo(x2, y2);
        ctx.stroke();
      }

      rafId = requestAnimationFrame(draw);
    };

    draw();

    return () => {
      if (!isLogo) window.removeEventListener('mousemove', onMove);
      cancelAnimationFrame(rafId);
    };
  }, [size, isLogo, strokeColor]);

  return (
    <div className="relative inline-flex items-center justify-center select-none">
      <canvas
        ref={canvasRef}
        style={{ width: size, height: size }}
        className={isLogo ? '' : 'cursor-crosshair transition-transform duration-500 hover:scale-[1.03]'}
      />
    </div>
  );
}
