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
      aria-label={isDark ? 'Açık temaya geç' : 'Koyu temaya geç'}
      aria-pressed={!isDark}
      title={isDark ? 'Açık temaya geç' : 'Koyu temaya geç'}
      className="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-full text-kd-text-muted transition-colors duration-150 hover:bg-kd-elevated hover:text-kd-text"
    >
      {isDark ? (
        <Sun className="h-[18px] w-[18px]" strokeWidth={1.75} aria-hidden="true" />
      ) : (
        <Moon className="h-[18px] w-[18px]" strokeWidth={1.75} aria-hidden="true" />
      )}
    </button>
  );
}
