import React from 'react';
import { render, screen } from '@testing-library/react';
import { describe, it, expect, vi } from 'vitest';

// Test if lucide-react can be imported
import { Cpu, Zap, Server } from 'lucide-react';

describe('Import debug', () => {
  it('lucide-react icons render', () => {
    render(<div><Cpu data-testid="cpu" /><Zap data-testid="zap" /></div>);
    expect(screen.getByTestId('cpu')).toBeInTheDocument();
    expect(screen.getByTestId('zap')).toBeInTheDocument();
  });

  it('react and dom work', () => {
    render(<div>Test</div>);
    expect(screen.getByText('Test')).toBeInTheDocument();
  });
});
