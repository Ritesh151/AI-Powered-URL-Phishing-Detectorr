import React from 'react';

const CyberCard = ({ children, className = '' }) => {
  return (
    <div className={`bg-white/10 backdrop-blur-md border border-cyber-green/30 rounded-lg p-6 shadow-lg hover:shadow-cyber-green/20 transition-shadow duration-300 ${className}`}>
      {children}
    </div>
  );
};

export default CyberCard;
