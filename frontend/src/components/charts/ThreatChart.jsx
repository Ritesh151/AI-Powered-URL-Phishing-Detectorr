import React from 'react';
import { Chart as ChartJS, ArcElement, Tooltip, Legend } from 'chart.js';
import { Pie } from 'react-chartjs-2';

ChartJS.register(ArcElement, Tooltip, Legend);

const ThreatChart = ({ data }) => {
  const chartData = {
    labels: ['Safe URLs', 'Phishing URLs'],
    datasets: [{
      data: [data.safe || 0, data.phishing || 0],
      backgroundColor: ['#00ff88', '#ff4444'],
      borderColor: ['#00ff88', '#ff4444'],
      borderWidth: 2,
    }],
  };

  const options = {
    responsive: true,
    plugins: {
      legend: {
        labels: {
          color: '#00d4ff',
        },
      },
    },
  };

  return (
    <div className="w-full max-w-md mx-auto">
      <Pie data={chartData} options={options} />
    </div>
  );
};

export default ThreatChart;
