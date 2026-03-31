import React from 'react';

const ScanButton = ({ onClick, isLoading, disabled }) => {
  return (
    <button
      onClick={onClick}
      disabled={disabled || isLoading}
      className="px-8 py-3 bg-cyber-green text-cyber-dark font-bold rounded-lg hover:bg-cyber-blue hover:text-white transition-all duration-300 disabled:opacity-50 disabled:cursor-not-allowed shadow-lg hover:shadow-cyber-green/50"
    >
      {isLoading ? (
        <div className="flex items-center">
          <div className="w-4 h-4 border-2 border-cyber-dark/30 border-t-cyber-dark rounded-full animate-spin mr-2"></div>
          Scanning...
        </div>
      ) : (
        'Scan URL'
      )}
    </button>
  );
};

export default ScanButton;
