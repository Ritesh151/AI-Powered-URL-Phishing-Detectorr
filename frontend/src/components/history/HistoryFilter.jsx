import React, { useState } from 'react';

const HistoryFilter = ({ onFilter }) => {
  const [filter, setFilter] = useState('');

  const handleChange = (e) => {
    setFilter(e.target.value);
    onFilter(e.target.value);
  };

  return (
    <div className="history-filter">
      <input
        type="text"
        placeholder="Filter history"
        value={filter}
        onChange={handleChange}
      />
    </div>
  );
};

export default HistoryFilter;
