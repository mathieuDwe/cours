import React from 'react';
import { render, screen } from '@testing-library/react';
import { describe, it, expect } from 'vitest';

function Hello() {
  return <div>Hello World</div>;
}

describe('Simple React test', () => {
  it('renders hello', () => {
    render(<Hello />);
    expect(screen.getByText('Hello World')).toBeInTheDocument();
  });

  it('renders a button', () => {
    render(<button type="button">Click me</button>);
    expect(screen.getByText('Click me')).toBeInTheDocument();
  });
});
