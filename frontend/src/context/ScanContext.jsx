import React, { createContext, useContext, useState } from 'react';

const ScanContext = createContext();

export const ScanProvider = ({ children }) => {
  const [scanResult, setScanResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);

  const resetScan = () => {
    setScanResult(null);
    setError(null);
  };

  return (
    <ScanContext.Provider value={{
      scanResult,
      setScanResult,
      loading,
      setLoading,
      error,
      setError,
      resetScan
    }}>
      {children}
    </ScanContext.Provider>
  );
};

export const useScanContext = () => useContext(ScanContext);
