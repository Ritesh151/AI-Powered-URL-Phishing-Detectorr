import React, { useMemo, useState } from 'react';
import { Link, NavLink } from 'react-router-dom';
import { FaBars, FaShieldAlt, FaTimes } from 'react-icons/fa';
import { APP_NAME } from '../../utils/constants';

const Navbar = () => {
  const [open, setOpen] = useState(false);

  const items = useMemo(
    () => [
      { to: '/', label: 'Home' },
      { to: '/scanner', label: 'Scanner' },
      { to: '/history', label: 'History' },
      { to: '/model-info', label: 'Model Info' },
      { to: '/about', label: 'About' },
    ],
    []
  );

  const linkClass = ({ isActive }) =>
    `px-3 py-2 rounded-md text-sm font-medium transition-colors ${
      isActive
        ? 'text-cyber-green bg-white/5'
        : 'text-cyber-blue hover:text-cyber-green hover:bg-white/5'
    }`;

  return (
    <nav className="bg-slate-950 border-b border-slate-800 sticky top-0 z-50">
      <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8">
        <div className="h-16 flex items-center justify-between">
          <Link
            to="/"
            className="flex items-center gap-3 text-slate-100 text-lg sm:text-xl font-semibold hover:text-white transition-colors"
            onClick={() => setOpen(false)}
          >
            <span className="inline-flex items-center justify-center w-9 h-9 rounded-lg bg-white/5 border border-slate-700">
              <FaShieldAlt />
            </span>
            <span className="tracking-wide">{APP_NAME}</span>
          </Link>

          <div className="hidden md:flex items-center gap-2">
            {items.map((item) => (
              <NavLink key={item.to} to={item.to} className={linkClass} end={item.to === '/'}>
                {item.label}
              </NavLink>
            ))}
          </div>

          <button
            type="button"
            className="md:hidden inline-flex items-center justify-center w-10 h-10 rounded-lg border border-slate-700 bg-white/5 text-slate-100 hover:text-white transition-colors"
            aria-label={open ? 'Close menu' : 'Open menu'}
            onClick={() => setOpen((v) => !v)}
          >
            {open ? <FaTimes /> : <FaBars />}
          </button>
        </div>
      </div>

      {open && (
        <div className="md:hidden border-t border-slate-800 bg-slate-950">
          <div className="max-w-6xl mx-auto px-4 sm:px-6 lg:px-8 py-3 flex flex-col gap-1">
            {items.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                className={linkClass}
                end={item.to === '/'}
                onClick={() => setOpen(false)}
              >
                {item.label}
              </NavLink>
            ))}
          </div>
        </div>
      )}
    </nav>
  );
};

export default Navbar;
