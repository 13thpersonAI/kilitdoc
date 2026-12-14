import { useRef, useState, type DragEvent } from 'react';
import {
  FileCode2,
  FileLock2,
  FileSpreadsheet,
  FileText,
  FolderOpen,
  RefreshCw,
  Trash2,
  UploadCloud,
} from 'lucide-react';
import type { SelectFileMode } from '../../shared/ipc-types';
import {
  formatBytes,
  KDOC_EXTENSION,
  KDOC_HTML_EXTENSION,
  mapErrorToUserMessage,
  SUPPORTED_DOCUMENT_EXTENSIONS,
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
  if (mode === 'decrypt' || ext === KDOC_EXTENSION) {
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
        'Yerel dosya seçici hazır değil',
        'KilitDoc masaüstü köprüsüne erişilemedi. Lütfen uygulamayı Electron masaüstü penceresinde çalıştırın.',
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
        'Sürüklenen dosya yolu alınamadı',
        'Lütfen "Belge Seç" düğmesini kullanarak dosyayı doğrudan bilgisayarınızdan seçin.',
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
        className={`rounded-control border p-4 transition-colors duration-150 ${
          isDragging
            ? 'border-kd-primary bg-kd-primary-soft/60'
            : 'border-kd-border-strong bg-kd-elevated'
        }`}
      >
        <div className="flex items-center justify-between gap-4">
          <div className="flex min-w-0 items-center gap-3.5">
            <div className="flex h-11 w-11 shrink-0 items-center justify-center rounded-control border border-kd-border bg-kd-primary-soft text-kd-primary">
              {renderFileIcon(selectedFile.ext, mode)}
            </div>

            <div className="min-w-0">
              <div className="flex items-center gap-2">
                <p className="truncate text-sm font-semibold text-kd-text">
                  {selectedFile.name}
                </p>
                <span className="shrink-0 rounded-md border border-kd-border bg-kd-surface px-2 py-0.5 font-mono text-[11px] font-semibold uppercase text-kd-primary">
                  {selectedFile.ext}
                </span>
              </div>
              <p className="mt-1 flex items-center gap-2 text-xs text-kd-text-muted tabular-nums">
                <span>{formatBytes(selectedFile.size)}</span>
                <span aria-hidden="true">·</span>
                <span className="truncate font-mono text-[11px]">
                  {selectedFile.filePath}
                </span>
              </p>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              disabled={disabled || isSelecting}
              onClick={() => {
                void handleSelectClick();
              }}
              className="inline-flex items-center gap-1.5 rounded-lg border border-kd-border bg-kd-surface px-3 py-2 text-xs font-semibold text-kd-text transition-colors duration-150 hover:border-kd-border-strong hover:bg-kd-surface-subtle disabled:opacity-50"
            >
              <RefreshCw
                className="h-3.5 w-3.5"
                strokeWidth={1.75}
                aria-hidden="true"
              />
              Değiştir
            </button>

            <button
              type="button"
              disabled={disabled}
              onClick={onFileCleared}
              aria-label="Seçili dosyayı kaldır"
              className="inline-flex h-8 w-8 items-center justify-center rounded-lg border border-kd-border bg-kd-surface text-kd-text-muted transition-colors duration-150 hover:border-kd-danger/40 hover:bg-kd-danger-soft hover:text-kd-danger disabled:opacity-50"
            >
              <Trash2
                className="h-3.5 w-3.5"
                strokeWidth={1.75}
                aria-hidden="true"
              />
            </button>
          </div>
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
      className={`rounded-control border-2 border-dashed p-7 text-center transition-colors duration-150 ${
        isDragging
          ? 'border-kd-primary bg-kd-primary-soft/65'
          : 'border-kd-border-strong bg-kd-surface-subtle/60 hover:border-kd-primary/60 hover:bg-kd-elevated/70'
      }`}
    >
      <div
        className={`mx-auto flex h-12 w-12 items-center justify-center rounded-full transition-colors duration-150 ${
          isDragging
            ? 'bg-kd-primary text-kd-primary-fg'
            : 'bg-kd-primary-soft text-kd-primary'
        }`}
      >
        <UploadCloud className="h-5 w-5" strokeWidth={1.75} aria-hidden="true" />
      </div>

      <p className="mt-4 text-sm font-semibold text-kd-text">
        {isDragging
          ? mode === 'encrypt'
            ? 'Bırakın — belge şifrelemeye hazır'
            : 'Bırakın — .kdoc paketi çözülmeye hazır'
          : mode === 'encrypt'
            ? 'Şifrelenecek belgeyi buraya sürükleyip bırakın'
            : 'Şifreli .kdoc paketini buraya sürükleyip bırakın'}
      </p>

      <p className="mt-1 text-xs text-kd-text-muted">
        {mode === 'encrypt'
          ? 'Belgeniz cihazınızdan çıkmadan yerel olarak şifrelenir (en fazla 100 MB).'
          : 'KilitDoc ile oluşturulmuş .kdoc kapsayıcıları ve .kdoc.html paketleri kabul edilir.'}
      </p>

      <div className="mt-4">
        <button
          type="button"
          disabled={disabled || isSelecting}
          onClick={() => {
            void handleSelectClick();
          }}
          className="inline-flex items-center gap-2 rounded-control border border-kd-border-strong bg-kd-surface px-4 py-2 text-xs font-semibold text-kd-text shadow-xs transition-colors duration-150 hover:border-kd-primary hover:bg-kd-elevated disabled:opacity-50"
        >
          <FolderOpen className="h-4 w-4 text-kd-primary" strokeWidth={1.75} aria-hidden="true" />
          {isSelecting
            ? 'Dosya seçici açılıyor…'
            : mode === 'encrypt'
              ? 'Bilgisayardan Belge Seç'
              : 'Bilgisayardan .kdoc Paketi Seç'}
        </button>
      </div>

      <div
        className="mt-5 flex flex-wrap items-center justify-center gap-1.5"
        aria-label="Desteklenen dosya uzantıları"
      >
        {mode === 'encrypt' ? (
          SUPPORTED_DOCUMENT_EXTENSIONS.map((ext) => (
            <span
              key={ext}
              className="rounded-md border border-kd-border bg-kd-surface px-2.5 py-0.5 font-mono text-[11px] font-medium text-kd-text-muted"
            >
              {ext}
            </span>
          ))
        ) : (
          <>
            <span className="rounded-md border border-kd-border bg-kd-surface px-2.5 py-0.5 font-mono text-[11px] font-medium text-kd-primary">
              {KDOC_EXTENSION}
            </span>
            <span className="rounded-md border border-kd-border bg-kd-surface px-2.5 py-0.5 font-mono text-[11px] font-medium text-kd-primary">
              {KDOC_HTML_EXTENSION}
            </span>
          </>
        )}
      </div>
    </div>
  );
}
