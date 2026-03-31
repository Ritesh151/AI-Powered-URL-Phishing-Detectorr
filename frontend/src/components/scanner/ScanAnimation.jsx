import React from 'react';

const ScanAnimation = ({ isActive }) => {
  if (!isActive) return null;

  return (
    <div className="flex flex-col items-center py-8">
      <div className="relative w-32 h-32">
        <div className="absolute inset-0 border-4 border-cyber-green/30 rounded-full"></div>
        <div className="absolute inset-0 border-4 border-cyber-blue rounded-full animate-spin" style={{clipPath: 'polygon(0 0, 50% 0, 50% 100%, 0% 100%)'}}></div>
        <div className="absolute inset-0 flex items-center justify-center">
          <div className="w-4 h-4 bg-cyber-green rounded-full animate-pulse"></div>
        </div>
      </div>
      <p className="text-cyber-green mt-4 text-lg font-semibold animate-pulse">Analyzing URL...</p>
    </div>
  );
};

export default ScanAnimation;
