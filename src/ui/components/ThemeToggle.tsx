import { Moon, Sun } from 'lucide-react';

export type ThemeMode = 'dark' | 'light';

interface ThemeToggleProps {
  readonly theme: ThemeMode;
  readonly onToggle: () => void;
}

export function ThemeToggle({ theme, onToggle }: ThemeToggleProps) {
  const isDark = theme === 'dark';

  return (
    <button
      type="button"
      onClick={onToggle}
      aria-label={
        isDark
          ? 'Açık temaya geç (Porcelain Paper)'
          : 'Koyu temaya geç (Obsidian Vault)'
      }
      aria-pressed={!isDark}
      title={isDark ? 'Açık temaya geç' : 'Koyu temaya geç'}
      className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-control border border-kd-border bg-kd-surface-subtle text-kd-text transition-colors duration-150 hover:border-kd-border-strong hover:bg-kd-elevated"
    >
      {isDark ? (
        <Sun className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
      ) : (
        <Moon className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
      )}
    </button>
  );
}
