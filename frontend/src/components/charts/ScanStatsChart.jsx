import React from 'react';
import { Chart as ChartJS, CategoryScale, LinearScale, BarElement, Title, Tooltip, Legend } from 'chart.js';
import { Bar } from 'react-chartjs-2';

ChartJS.register(CategoryScale, LinearScale, BarElement, Title, Tooltip, Legend);

const ScanStatsChart = ({ data }) => {
  const chartData = {
    labels: data.labels || ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'],
    datasets: [{
      label: 'Scans',
      data: data.values || [12, 19, 3, 5, 2, 3, 9],
      backgroundColor: '#00d4ff',
      borderColor: '#00d4ff',
      borderWidth: 1,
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
      title: {
        display: true,
        text: 'Scan Statistics',
        color: '#00d4ff',
      },
    },
    scales: {
      y: {
        ticks: {
          color: '#00d4ff',
        },
      },
      x: {
        ticks: {
          color: '#00d4ff',
        },
      },
    },
  };

  return (
    <div className="w-full max-w-lg mx-auto">
      <Bar data={chartData} options={options} />
    </div>
  );
};

export default ScanStatsChart;
