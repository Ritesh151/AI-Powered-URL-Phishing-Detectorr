import React, { useEffect, useState } from 'react';
import HistoryTable from '../components/history/HistoryTable';
import HistoryFilter from '../components/history/HistoryFilter';
import { getHistory } from '../services/historyService';
import { getApiErrorMessage } from '../services/api';

const History = () => {
  const [history, setHistory] = useState([]);
  const [loadError, setLoadError] = useState(null);

  const [filteredHistory, setFilteredHistory] = useState(history);

  useEffect(() => {
    const load = async () => {
      try {
        const res = await getHistory();
        setHistory(res);
        setFilteredHistory(res);
      } catch (err) {
        setLoadError(getApiErrorMessage(err) || 'Failed to load history');
      }
    };
    load();
  }, []);

  const handleFilter = (query) => {
    const filtered = history.filter(item => item.url.toLowerCase().includes(query.toLowerCase()));
    setFilteredHistory(filtered);
  };

  return (
    <div className="container mx-auto py-12 px-4">
      <h1 className="text-4xl font-bold text-cyber-green mb-8 text-center">Scan History</h1>
      <HistoryFilter onFilter={handleFilter} />
      {loadError && <p className="text-red-400 text-center mb-4">{loadError}</p>}
      <HistoryTable history={filteredHistory} />
    </div>
  );
};

export default History;
