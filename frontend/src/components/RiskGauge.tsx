import React, { useEffect, useState } from 'react';

interface RiskGaugeProps {
  score: number;
  size?: number;
}

const RiskGauge: React.FC<RiskGaugeProps> = ({ score, size = 200 }) => {
  const [animatedScore, setAnimatedScore] = useState(0);

  useEffect(() => {
    const timer = setTimeout(() => setAnimatedScore(score), 100);
    return () => clearTimeout(timer);
  }, [score]);

  const getColor = (value: number) => {
    if (value >= 80) return { start: '#ef4444', end: '#dc2626' };
    if (value >= 60) return { start: '#f97316', end: '#ea580c' };
    if (value >= 40) return { start: '#eab308', end: '#ca8a04' };
    if (value >= 20) return { start: '#3b82f6', end: '#2563eb' };
    return { start: '#22c55e', end: '#16a34a' };
  };

  const colors = getColor(animatedScore);
  const radius = (size - 20) / 2;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (animatedScore / 100) * circumference;

  return (
    <div className="relative" style={{ width: size, height: size }}>
      {/* Background Circle */}
      <svg className="transform -rotate-90" width={size} height={size}>
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          stroke="#374151"
          strokeWidth="12"
          fill="none"
        />
        {/* Gradient Definition */}
        <defs>
          <linearGradient id="gaugeGradient" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor={colors.start} />
            <stop offset="100%" stopColor={colors.end} />
          </linearGradient>
        </defs>
        {/* Progress Circle */}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          stroke="url(#gaugeGradient)"
          strokeWidth="12"
          fill="none"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={strokeDashoffset}
          className="transition-all duration-1000 ease-out"
        />
        {/* Tick Marks */}
        {[0, 20, 40, 60, 80, 100].map((tick) => {
          const angle = (tick / 100) * 360 - 90;
          const rad = (angle * Math.PI) / 180;
          const x1 = size / 2 + (radius - 8) * Math.cos(rad);
          const y1 = size / 2 + (radius - 8) * Math.sin(rad);
          const x2 = size / 2 + (radius + 4) * Math.cos(rad);
          const y2 = size / 2 + (radius + 4) * Math.sin(rad);
          return (
            <line
              key={tick}
              x1={x1}
              y1={y1}
              x2={x2}
              y2={y2}
              stroke="#6b7280"
              strokeWidth="2"
            />
          );
        })}
      </svg>

      {/* Center Display */}
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span
          className="text-5xl font-bold transition-colors duration-500"
          style={{ color: colors.start }}
        >
          {animatedScore}
        </span>
        <span className="text-gray-400 text-sm">Risk Score</span>
      </div>

      {/* Glow Effect */}
      <div
        className="absolute inset-0 rounded-full opacity-20 blur-xl transition-all duration-1000"
        style={{ backgroundColor: colors.start }}
      />
    </div>
  );
};

export default RiskGauge;
