import React from 'react';
import { APP_NAME } from '../../utils/constants';

const Footer = () => {
  const year = new Date().getFullYear();
  return (
    <footer className="border-t border-slate-800">
      <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-6 text-center text-sm text-slate-400">
        <span className="text-slate-200">{APP_NAME}</span> &middot; &copy; {year}
      </div>
    </footer>
  );
};

export default Footer;
