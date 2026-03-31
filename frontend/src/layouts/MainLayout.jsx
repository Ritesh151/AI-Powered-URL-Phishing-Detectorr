import React from 'react';
import { Outlet } from 'react-router-dom';
import Navbar from '../components/common/Navbar';
import Footer from '../components/common/Footer';
import PageWrapper from '../components/common/PageWrapper';

const MainLayout = () => {
  return (
    <div className="min-h-screen flex flex-col bg-slate-950 text-slate-100">
      <Navbar />
      <main className="flex-grow">
        <PageWrapper>
          <Outlet />
        </PageWrapper>
      </main>
      <Footer />
    </div>
  );
};

export default MainLayout;
