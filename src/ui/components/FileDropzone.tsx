import { useRef, useState, type DragEvent } from 'react';
import {
  FileCode2,
  FileLock2,
  FileSpreadsheet,
  FileText,
  X,
} from 'lucide-react';
import type { SelectFileMode } from '../../shared/ipc-types';
import {
  formatBytes,
  KDOC_EXTENSION,
  KDOC_HTML_EXTENSION,
  mapErrorToUserMessage,
  validateSelectedFile,
  type SelectedFileSummary,
} from '../utils/uiHelpers';

interface FileDropzoneProps {
  readonly mode: SelectFileMode;
  readonly selectedFile: SelectedFileSummary | null;
  readonly disabled?: boolean;
  readonly onFileSelected: (file: SelectedFileSummary) => void;
  readonly onFileCleared: () => void;
  readonly onValidationError: (title: string, message: string) => void;
}

function renderFileIcon(ext: string, mode: SelectFileMode) {
  if (mode === 'decrypt' || ext === KDOC_EXTENSION || ext === KDOC_HTML_EXTENSION) {
    return (
      <FileLock2 className="h-5 w-5" strokeWidth={1.75} aria-hidden="true" />
    );
  }
  if (ext === '.csv') {
    return (
      <FileSpreadsheet
        className="h-5 w-5"
        strokeWidth={1.75}
        aria-hidden="true"
      />
    );
  }
  if (ext === '.md') {
    return (
      <FileCode2 className="h-5 w-5" strokeWidth={1.75} aria-hidden="true" />
    );
  }
  return <FileText className="h-5 w-5" strokeWidth={1.75} aria-hidden="true" />;
}

export function FileDropzone({
  mode,
  selectedFile,
  disabled = false,
  onFileSelected,
  onFileCleared,
  onValidationError,
}: FileDropzoneProps) {
  const [isDragging, setIsDragging] = useState(false);
  const [isSelecting, setIsSelecting] = useState(false);
  const dragDepthRef = useRef(0);

  const handleSelectClick = async (): Promise<void> => {
    if (disabled || isSelecting) {
      return;
    }

    const bridge = window.kilitdoc;
    if (!bridge) {
      onValidationError(
        'Dosya seçici hazır değil',
        'Lütfen KilitDoc masaüstü uygulamasını yeniden başlatıp tekrar deneyin.',
      );
      return;
    }

    setIsSelecting(true);
    try {
      const result = await bridge.selectFile({ mode });
      if (result.canceled) {
        return;
      }

      const validation = validateSelectedFile(
        { name: result.name, size: result.size },
        mode,
      );
      if (!validation.valid) {
        onValidationError('Dosya kabul edilmedi', validation.message);
        return;
      }

      onFileSelected({
        filePath: result.filePath,
        name: result.name,
        size: result.size,
        ext: result.ext,
        mimeType: result.mimeType,
      });
    } catch (error: unknown) {
      const mapped = mapErrorToUserMessage(error, mode);
      onValidationError(mapped.title, mapped.message);
    } finally {
      setIsSelecting(false);
    }
  };

  const handleDragEnter = (event: DragEvent<HTMLDivElement>): void => {
    event.preventDefault();
    event.stopPropagation();
    if (disabled) {
      return;
    }
    dragDepthRef.current += 1;
    setIsDragging(true);
  };

  const handleDragOver = (event: DragEvent<HTMLDivElement>): void => {
    event.preventDefault();
    event.stopPropagation();
    if (disabled) {
      return;
    }
    event.dataTransfer.dropEffect = 'copy';
  };

  const handleDragLeave = (event: DragEvent<HTMLDivElement>): void => {
    event.preventDefault();
    event.stopPropagation();
    dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
    if (dragDepthRef.current === 0) {
      setIsDragging(false);
    }
  };

  const handleDrop = (event: DragEvent<HTMLDivElement>): void => {
    event.preventDefault();
    event.stopPropagation();
    dragDepthRef.current = 0;
    setIsDragging(false);

    if (disabled) {
      return;
    }

    const droppedFile = event.dataTransfer.files[0];
    if (!droppedFile) {
      return;
    }

    const validation = validateSelectedFile(
      { name: droppedFile.name, size: droppedFile.size },
      mode,
    );
    if (!validation.valid) {
      onValidationError(
        validation.code === 'UNSUPPORTED_FILE_TYPE'
          ? 'Desteklenmeyen dosya türü'
          : validation.code === 'FILE_TOO_LARGE'
            ? 'Dosya boyut sınırı aşıldı'
            : 'Boş dosya seçildi',
        validation.message,
      );
      return;
    }

    const bridge = window.kilitdoc;
    const resolvedPath = bridge ? bridge.getFilePathForDrop(droppedFile) : '';
    if (!resolvedPath) {
      onValidationError(
        'Sürüklenen dosya açılamadı',
        'Lütfen "veya bilgisayardan seçin" düğmesiyle dosyayı doğrudan seçin.',
      );
      return;
    }

    onFileSelected({
      filePath: resolvedPath,
      name: droppedFile.name,
      size: droppedFile.size,
      ext: validation.ext,
      mimeType: droppedFile.type || 'application/octet-stream',
    });
  };

  if (selectedFile) {
    return (
      <div
        onDragEnter={handleDragEnter}
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
        className={`flex items-center justify-between gap-3 rounded-control border px-4 py-3.5 transition-colors duration-150 ${
          isDragging
            ? 'border-kd-primary bg-kd-primary-soft'
            : 'border-kd-border bg-kd-elevated'
        }`}
      >
        <div className="flex min-w-0 items-center gap-3">
          <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-kd-primary-soft text-kd-primary">
            {renderFileIcon(selectedFile.ext, mode)}
          </div>

          <div className="min-w-0">
            <p className="truncate text-sm font-medium text-kd-text">
              {selectedFile.name}
            </p>
            <p className="mt-0.5 text-xs text-kd-text-muted tabular-nums">
              {formatBytes(selectedFile.size)}
            </p>
          </div>
        </div>

        <div className="flex shrink-0 items-center gap-1">
          <button
            type="button"
            disabled={disabled || isSelecting}
            onClick={() => {
              void handleSelectClick();
            }}
            className="rounded-lg px-2.5 py-1.5 text-xs font-medium text-kd-text-muted transition-colors duration-150 hover:bg-kd-surface hover:text-kd-text disabled:opacity-50"
          >
            Değiştir
          </button>

          <button
            type="button"
            disabled={disabled}
            onClick={onFileCleared}
            aria-label="Seçili dosyayı kaldır"
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg text-kd-text-muted transition-colors duration-150 hover:bg-kd-surface hover:text-kd-text disabled:opacity-50"
          >
            <X className="h-4 w-4" strokeWidth={1.75} aria-hidden="true" />
          </button>
        </div>
      </div>
    );
  }

  return (
    <div
      onDragEnter={handleDragEnter}
      onDragOver={handleDragOver}
      onDragLeave={handleDragLeave}
      onDrop={handleDrop}
      className={`flex min-h-[220px] flex-col items-center justify-center rounded-2xl border border-dashed px-6 py-8 text-center transition-colors duration-150 ${
        isDragging
          ? 'border-kd-primary bg-kd-primary-soft'
          : 'border-kd-border-strong bg-kd-elevated/50 hover:border-kd-primary/50 hover:bg-kd-elevated/80'
      }`}
    >
      <div
        className={`flex h-12 w-12 items-center justify-center rounded-2xl transition-colors duration-150 ${
          isDragging
            ? 'bg-kd-primary text-kd-primary-fg'
            : 'bg-kd-primary-soft text-kd-primary'
        }`}
      >
        <FileLock2 className="h-5 w-5" strokeWidth={1.75} aria-hidden="true" />
      </div>

      <p className="mt-4 text-[15px] font-medium text-kd-text">
        {isDragging ? 'Bırakın, dosya hazır' : 'Dosyanızı buraya bırakın'}
      </p>

      <button
        type="button"
        disabled={disabled || isSelecting}
        onClick={() => {
          void handleSelectClick();
        }}
        className="mt-2.5 rounded-lg px-3 py-1.5 text-sm font-medium text-kd-primary transition-colors duration-150 hover:bg-kd-primary-soft disabled:opacity-50"
      >
        {isSelecting ? 'Dosya seçici açılıyor…' : 'veya bilgisayardan seçin'}
      </button>

      <p className="mt-5 text-xs text-kd-text-muted/80">
        {mode === 'encrypt' ? 'PDF · Word · Metin' : '.kdoc · .kdoc.html'}
      </p>
    </div>
  );
}
