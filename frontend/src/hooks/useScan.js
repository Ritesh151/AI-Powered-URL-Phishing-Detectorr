import { useState } from 'react';
import { scanUrl } from '../services/scanService';
import { getApiErrorMessage } from '../services/api';

export const useScan = () => {
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState(null);

  const performScan = async (url) => {
    setLoading(true);
    setError(null);
    try {
      const res = await scanUrl(url);
      setResult(res);
    } catch (err) {
      setError(getApiErrorMessage(err));
    } finally {
      setLoading(false);
    }
  };

  return { loading, result, error, performScan };
};
