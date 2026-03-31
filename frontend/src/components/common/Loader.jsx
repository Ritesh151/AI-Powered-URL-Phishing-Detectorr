import React from 'react';

const Loader = () => {
  return (
    <div className="flex flex-col items-center justify-center py-12">
      <div className="relative">
        <div className="w-16 h-16 border-4 border-cyber-green/30 border-t-cyber-green rounded-full animate-spin"></div>
        <div className="absolute inset-0 w-16 h-16 border-4 border-cyber-blue/30 border-t-cyber-blue rounded-full animate-spin" style={{animationDirection: 'reverse', animationDuration: '1.5s'}}></div>
      </div>
      <p className="text-cyber-green mt-4 text-lg font-semibold animate-pulse">Scanning...</p>
    </div>
  );
};

export default Loader;
