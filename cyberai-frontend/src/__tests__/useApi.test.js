import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { renderHook, act, cleanup } from '@testing-library/react';

beforeEach(() => {
  localStorage.clear();
  vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('offline')));
});

afterEach(async () => {
  cleanup();
  await act(async () => {
    await Promise.resolve();
  });
  vi.unstubAllGlobals();
});

describe('useApi hook', () => {
  it('should have default config', async () => {
    const { useApi } = await import('../hooks/useApi.js');
    const { result, unmount } = renderHook(() => useApi());
    await act(async () => {
      await Promise.resolve();
    });

    expect(result.current.config.apiUrl).toBe('http://localhost:8005');
    expect(result.current.backendOnline).toBe(false);
    unmount();
  });

  it('should persist config to localStorage', async () => {
    const { useApi } = await import('../hooks/useApi.js');
    const { result, unmount } = renderHook(() => useApi());

    act(() => {
      result.current.setConfig({ apiUrl: 'http://localhost:9000' });
    });
    await act(async () => {
      await Promise.resolve();
    });

    const saved = JSON.parse(localStorage.getItem('cyberai_cfg'));
    expect(saved.apiUrl).toBe('http://localhost:9000');
    unmount();
  });
});
