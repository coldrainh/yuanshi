package selfupdate

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// 这是"发布产物 ↔ 更新端"的契约测试。
//
// build.sh 打出来的包必须能被 selfupdate 认出来，否则线上更新会静默失败：
// 页面显示"有新版本"，下载完成，然后在解包那一步报"发布包里没有找到 yuanshi"。
// 这条契约由三方共同决定，任何一方改名都会让链路断掉：
//
//	build.sh          package_name="yuanshi-<ver>-<os>-<arch>"
//	                  zip 内目录 <package_name>/yuanshi
//	selfupdate.AssetName   拼出 <包名>.zip 去 Release 里找
//	extractBinary          按**基名** yuanshi 在 zip 里匹配
//
// 所以这里用真实命名规则造一个包，再走一遍真实的解包与校验和解析。
func TestReleaseArtifactContract(t *testing.T) {
	const (
		tag    = "v0.3.32"
		goos   = "linux"
		goarch = "amd64"
	)
	binName := "yuanshi"
	if runtime.GOOS == "windows" {
		binName = "yuanshi.exe"
	}

	// 1) 包名必须与 AssetName 一致
	asset := AssetName(tag, goos, goarch)
	if asset != "yuanshi-0.3.32-linux-amd64.zip" {
		t.Fatalf("AssetName = %q，与 build.sh 的命名规则不一致", asset)
	}

	// 2) 按 build.sh 的真实布局造包：<包名去掉 .zip>/<二进制>
	dir := t.TempDir()
	zipPath := filepath.Join(dir, asset)
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	root := asset[:len(asset)-len(".zip")]
	entries := map[string]string{
		root + "/" + binName:          "#!/bin/sh\nexit 0\n",
		root + "/README.md":           "readme",
		root + "/config.example.json": "{}",
	}
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(zipPath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	// 3) 更新端必须能从包里按基名取出二进制
	dst := filepath.Join(dir, "staged")
	if err := extractBinary(zipPath, dst); err != nil {
		t.Fatalf("extractBinary 认不出发布包: %v", err)
	}
	st, err := os.Stat(dst)
	if err != nil {
		t.Fatalf("解包后文件不存在: %v", err)
	}
	if st.Mode().Perm()&0o111 == 0 {
		t.Error("解出的二进制必须带执行位，否则换装后起不来")
	}

	// 4) SHA256SUMS 的格式必须能被 parseSums 解析
	sum := fmt.Sprintf("%x", sha256.Sum256(buf.Bytes()))
	sums := parseSums(sum + "  " + asset + "\n")
	got, ok := sums[asset]
	if !ok {
		t.Fatalf("parseSums 解析不出 %q，键: %v", asset, sums)
	}
	if got != sum {
		t.Fatalf("摘要不匹配: got %q, want %q", got, sum)
	}
}

// 缺了二进制时必须明确失败，而不是产出一个空文件让换装把服务搞挂。
func TestExtractBinaryRejectsPackageWithoutBinary(t *testing.T) {
	dir := t.TempDir()
	zipPath := filepath.Join(dir, "yuanshi-0.3.32-linux-amd64.zip")
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("yuanshi-0.3.32-linux-amd64/README.md")
	_, _ = w.Write([]byte("only docs"))
	_ = zw.Close()
	if err := os.WriteFile(zipPath, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}

	err := extractBinary(zipPath, filepath.Join(dir, "out"))
	if err == nil {
		t.Fatal("包里没有二进制时必须报错")
	}
}
