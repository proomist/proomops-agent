package executor

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

var ErrPathNotAllowed = errors.New("executor: dosya yolu izinli listede değil")

// WriteAllowedRootFile, M6 güvenli kayıt zincirinde yalnızca AgentConfig.AllowedWritePaths
// içinde açıkça izin verilen yollara symlink/yol kaçışı denetimiyle atomik yazar (M4-AJN-19).
func WriteAllowedRootFile(allowedPaths []string, targetPath string, content []byte, mode os.FileMode) error {
	cleanTarget := filepath.Clean(targetPath)
	if !filepath.IsAbs(cleanTarget) {
		return fmt.Errorf("%w: mutlak yol gerekli", ErrPathNotAllowed)
	}
	allowed := false
	for _, p := range allowedPaths {
		if filepath.Clean(p) == cleanTarget {
			allowed = true
			break
		}
	}
	if !allowed {
		return fmt.Errorf("%w: %s", ErrPathNotAllowed, cleanTarget)
	}

	parent := filepath.Dir(cleanTarget)
	resolvedParent, err := filepath.EvalSymlinks(parent)
	if err != nil {
		return fmt.Errorf("executor: üst dizin çözülemedi: %w", err)
	}
	// Hedef dosya varsa symlink olmadığını doğrula.
	if info, err := os.Lstat(cleanTarget); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: symlink üzerine yazılamaz", ErrPathNotAllowed)
		}
	}
	finalPath := filepath.Join(resolvedParent, filepath.Base(cleanTarget))
	if !strings.HasPrefix(finalPath, "/") {
		return ErrPathNotAllowed
	}

	tmp, err := os.CreateTemp(resolvedParent, ".proomops-write-*")
	if err != nil {
		return fmt.Errorf("executor: geçici dosya oluşturulamadı: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("executor: geçici dosyaya yazılamadı: %w", err)
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("executor: dosya izni ayarlanamadı: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("executor: dosya diske yazılamadı: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("executor: geçici dosya kapatılamadı: %w", err)
	}
	if err := os.Rename(tmpName, finalPath); err != nil {
		return fmt.Errorf("executor: atomik değiştirme başarısız: %w", err)
	}
	cleanup = false
	return nil
}
