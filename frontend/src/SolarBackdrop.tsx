import React, { useEffect, useRef } from "react";

interface SolarBackdropProps {
  intensity?: "hero" | "subtle";
}

export default function SolarBackdrop({ intensity = "hero" }: SolarBackdropProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let animId = 0;
    let width = (canvas.width = window.innerWidth);
    let height = (canvas.height = window.innerHeight);

    const handleResize = () => {
      width = canvas.width = window.innerWidth;
      height = canvas.height = window.innerHeight;
    };
    window.addEventListener("resize", handleResize);

    // Subtle monochrome starfield + orbital dust
    const stars = Array.from({ length: 75 }, () => ({
      x: Math.random() * width,
      y: Math.random() * height,
      r: Math.random() * 1.15 + 0.25,
      a: Math.random() * 0.45 + 0.1,
      speed: Math.random() * 0.004 + 0.001,
      phase: Math.random() * Math.PI * 2,
    }));

    const startTime = performance.now();

    const draw = (now: number) => {
      const t = (now - startTime) * 0.001;
      ctx.clearRect(0, 0, width, height);

      const cx = width * 0.5;
      const cy = intensity === "hero" ? height * 0.46 : height * 0.18;
      const baseRadius = Math.min(width, height) * (intensity === "hero" ? 0.34 : 0.28);
      const alphaScale = intensity === "hero" ? 1 : 0.45;

      // Ambient solar corona radial glow
      const pulse = 1 + Math.sin(t * 0.55) * 0.035;
      const corona = ctx.createRadialGradient(
        cx,
        cy,
        baseRadius * 0.72,
        cx,
        cy,
        baseRadius * 1.85 * pulse
      );
      corona.addColorStop(0, `rgba(255, 255, 255, ${0.09 * alphaScale})`);
      corona.addColorStop(0.32, `rgba(212, 212, 216, ${0.045 * alphaScale})`);
      corona.addColorStop(0.68, `rgba(113, 113, 122, ${0.015 * alphaScale})`);
      corona.addColorStop(1, "rgba(5, 5, 7, 0)");

      ctx.fillStyle = corona;
      ctx.beginPath();
      ctx.arc(cx, cy, baseRadius * 1.9 * pulse, 0, Math.PI * 2);
      ctx.fill();

      // Subtle starfield
      for (const s of stars) {
        const twinkle = s.a * (0.65 + 0.35 * Math.sin(t * 1.4 + s.phase));
        ctx.fillStyle = `rgba(244, 244, 245, ${twinkle * alphaScale})`;
        ctx.beginPath();
        ctx.arc(s.x, s.y, s.r, 0, Math.PI * 2);
        ctx.fill();
      }

      // Precision orbital rings (monochrome silver hairlines)
      const rings = [
        { r: baseRadius * 0.92, opacity: 0.16, speed: 0.14, arc: Math.PI * 0.65 },
        { r: baseRadius * 1.18, opacity: 0.09, speed: -0.09, arc: Math.PI * 0.45 },
        { r: baseRadius * 1.48, opacity: 0.055, speed: 0.06, arc: Math.PI * 0.35 },
      ];

      for (const ring of rings) {
        ctx.strokeStyle = `rgba(255, 255, 255, ${ring.opacity * 0.45 * alphaScale})`;
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.arc(cx, cy, ring.r, 0, Math.PI * 2);
        ctx.stroke();

        // Moving luminous orbital arc
        const angle = t * ring.speed;
        ctx.strokeStyle = `rgba(255, 255, 255, ${ring.opacity * 1.7 * alphaScale})`;
        ctx.lineWidth = 1.25;
        ctx.beginPath();
        ctx.arc(cx, cy, ring.r, angle, angle + ring.arc);
        ctx.stroke();

        // Tiny orbiting node dot
        const nx = cx + Math.cos(angle + ring.arc) * ring.r;
        const ny = cy + Math.sin(angle + ring.arc) * ring.r;
        ctx.fillStyle = `rgba(255, 255, 255, ${ring.opacity * 2.6 * alphaScale})`;
        ctx.beginPath();
        ctx.arc(nx, ny, 1.8, 0, Math.PI * 2);
        ctx.fill();
      }

      // Eclipse core (crisp dark sphere with subtle rim light)
      if (intensity === "hero") {
        const coreR = baseRadius * 0.74;
        ctx.fillStyle = "rgba(5, 5, 7, 0.92)";
        ctx.beginPath();
        ctx.arc(cx, cy, coreR, 0, Math.PI * 2);
        ctx.fill();

        const rim = ctx.createLinearGradient(cx - coreR, cy - coreR, cx + coreR, cy + coreR);
        rim.addColorStop(0, "rgba(255, 255, 255, 0.28)");
        rim.addColorStop(0.45, "rgba(255, 255, 255, 0.05)");
        rim.addColorStop(1, "rgba(255, 255, 255, 0.14)");
        ctx.strokeStyle = rim;
        ctx.lineWidth = 1;
        ctx.stroke();
      }

      animId = requestAnimationFrame(draw);
    };

    animId = requestAnimationFrame(draw);
    return () => {
      cancelAnimationFrame(animId);
      window.removeEventListener("resize", handleResize);
    };
  }, [intensity]);

  return (
    <div className="pointer-events-none fixed inset-0 z-0 overflow-hidden bg-[#050507]">
      {/* Subtle architectural grid */}
      <div
        className="absolute inset-0 opacity-[0.035]"
        style={{
          backgroundImage:
            "linear-gradient(to right, #ffffff 1px, transparent 1px), linear-gradient(to bottom, #ffffff 1px, transparent 1px)",
          backgroundSize: "72px 72px",
        }}
      />
      <canvas ref={canvasRef} className="absolute inset-0 h-full w-full" />
      {/* Vignette */}
      <div
        className="absolute inset-0"
        style={{
          background:
            "radial-gradient(circle at 50% 45%, transparent 25%, rgba(5, 5, 7, 0.85) 100%)",
        }}
      />
    </div>
  );
}

