// 通用原子写工具：先写同目录临时文件再 rename，保证崩溃/断电时不会留下
// 半截 JSON（会被下一次启动当成损坏文件）。配对记录、后端登记表与模式选择
// 都通过它落盘。

package main

import (
	"os"
	"path/filepath"
)

// writeFileAtomic 原子写入文件：同目录 .tmp → fsync → rename。
// mode 为最终文件权限（敏感文件用 0600）。
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	// 先把内容刷到介质再改名：否则 rename 已生效但内容仍在页缓存，
	// 断电后可能得到一个空文件。
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	// 确保最终权限正确（OpenFile 的 mode 受 umask 影响）。
	if err := os.Chmod(tmp, mode); err != nil && !os.IsNotExist(err) {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
