package selfupdate

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// 对着真实 Release 跑完整 stageAt：下载 → SHA256 校验 → 解包 → 暂存。
//
// 只在显式设置 YUANSHI_UPDATE_PROXY 时运行，因为要访问 GitHub。默认跳过，
// CI 和日常 go test 不受影响。跑法：
//
//	YUANSHI_UPDATE_PROXY=http://127.0.0.1:7897 \
//	  go test ./selfupdate -run TestLiveReleaseStage -v
//
// 它验证的是"发布产物 ↔ 更新端"在真实网络下的契约：资产命名、SHA256SUMS
// 内容、包内二进制基名、执行位。前面用合成包的契约测试能挡住改名，但挡不住
// "build.sh 实际打出来的包与测试构造的不一致"，只有这条能。
func TestLiveReleaseStage(t *testing.T) {
	proxy := os.Getenv("YUANSHI_UPDATE_PROXY")
	if proxy == "" {
		t.Skip("未设置 YUANSHI_UPDATE_PROXY，跳过真实网络测试")
	}
	tag := os.Getenv("YUANSHI_UPDATE_TAG")
	if tag == "" {
		tag = "v0.3.32"
	}

	c, err := NewClient(proxy)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// 直接拼资产 URL，不走 GitHub API：API 对未认证请求限流很严
	// （每 IP 每小时 60 次），而下载走的是另一套配额。
	base := "https://github.com/coldrainh/yuanshi/releases/download/" + tag + "/"
	assetName := AssetName(tag, runtime.GOOS, runtime.GOARCH)
	rel := &Release{
		TagName: tag,
		Assets: []Asset{
			{Name: assetName, URL: base + assetName},
			{Name: "SHA256SUMS", URL: base + "SHA256SUMS"},
		},
	}

	dir := t.TempDir()
	bin := "yuanshi"
	if runtime.GOOS == "windows" {
		bin = "yuanshi.exe"
	}
	p := Paths{
		Dir:     dir,
		Current: filepath.Join(dir, bin),
		New:     filepath.Join(dir, bin+".new"),
		Sum:     filepath.Join(dir, bin+".new.sha256"),
		Old:     filepath.Join(dir, bin+".old"),
		Marker:  filepath.Join(dir, bin+".upgrade.json"),
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	var last Phase
	err = stageAt(ctx, c, rel, "0.3.31", func(ph Phase, pct int, msg string) {
		last = ph
	}, p)
	if err != nil {
		t.Fatalf("stageAt 失败（资产 %s）: %v", assetName, err)
	}
	if last != PhaseStaged {
		t.Fatalf("最终阶段应为 PhaseStaged，实际 %v", last)
	}

	st, err := os.Stat(p.New)
	if err != nil {
		t.Fatalf("暂存件不存在: %v", err)
	}
	if st.Size() == 0 {
		t.Fatal("暂存件为空")
	}
	if st.Mode().Perm()&0o111 == 0 {
		t.Fatal("暂存件没有执行位，换装后起不来")
	}
	t.Logf("暂存成功：%s（%d 字节，权限 %v）", p.New, st.Size(), st.Mode().Perm())
}
