import { useState, useEffect, createContext, useContext } from 'react';
import { getHistory, saveScanResult } from '../services/historyService';

const ScanContext = createContext();

export const ScanProvider = ({ children }) => {
  const [history, setHistory] = useState([]);

  const loadHistory = async () => {
    try {
      const res = await getHistory();
      setHistory(res);
    } catch (error) {
      console.error(error);
    }
  };

  const addToHistory = async (result) => {
    try {
      await saveScanResult(result);
      loadHistory();
    } catch (error) {
      console.error(error);
    }
  };

  useEffect(() => {
    loadHistory();
  }, []);

  return (
    <ScanContext.Provider value={{ history, addToHistory }}>
      {children}
    </ScanContext.Provider>
  );
};

export const useScanContext = () => useContext(ScanContext);
