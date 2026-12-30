package model

import "testing"

func TestRuntimeEnvHeadline(t *testing.T) {
	cases := []struct {
		env  RuntimeEnv
		want string
	}{
		{RuntimeEnv{Kind: EnvContainer, Platform: "Kubernetes"}, "容器内（Kubernetes）"},
		{RuntimeEnv{Kind: EnvPhysical}, "物理机"},
		// 零值不能渲染成空白：空白读起来像「这里没什么好说的」，而本维度存在的
		// 全部意义就是不让人把「没查」读成「没事」。
		{RuntimeEnv{}, EnvUnknown},
	}
	for _, c := range cases {
		if got := c.env.Headline(); got != c.want {
			t.Errorf("Headline()=%q，应为 %q", got, c.want)
		}
	}
}
