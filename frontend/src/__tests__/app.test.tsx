import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { LandingPage } from '../pages/LandingPage';
import { IntegrityBadge, SeverityBadge, TerminalPanel } from '../components/UI';

describe('TRACE Forensic UI Components', () => {
  it('renders the landing page headline and demo CTA', () => {
    render(
      <MemoryRouter>
        <LandingPage />
      </MemoryRouter>
    );
    expect(screen.getByText('Every Digital Trace Tells a Story.')).toBeInTheDocument();
    expect(screen.getByText(/Explore Demo Workspace/i)).toBeInTheDocument();
  });

  it('renders integrity and severity badges accurately', () => {
    render(
      <>
        <IntegrityBadge status="verified" />
        <IntegrityBadge status="tampered" />
        <SeverityBadge level="critical" />
      </>
    );
    expect(screen.getByText('VERIFIED')).toBeInTheDocument();
    expect(screen.getByText('TAMPERED')).toBeInTheDocument();
    expect(screen.getByText('critical')).toBeInTheDocument();
  });

  it('renders terminal execution logs', () => {
    render(
      <TerminalPanel
        title="ENGINE TEST"
        lines={['[TRACE ENGINE]', '> Calculating SHA-256...']}
      />
    );
    expect(screen.getByText('ENGINE TEST')).toBeInTheDocument();
    expect(screen.getByText('> Calculating SHA-256...')).toBeInTheDocument();
  });
});
