import React from 'react';
import { BrowserRouter } from 'react-router-dom';
import { ScanProvider } from './context/ScanContext';
import AppRoutes from './routes/AppRoutes';
import './styles/global.css';

function App() {
  return (
    <ScanProvider>
      <BrowserRouter>
        <AppRoutes />
      </BrowserRouter>
    </ScanProvider>
  );
}

export default App;
