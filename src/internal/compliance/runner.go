// =======================================
// @author : parkjunhong77@gmail.com
// @title : KISA/CIS 컴플라이언스 프로파일 실행 오케스트레이터
// @license : Apache License 2.0
// @since : 2026-12-23
// @desc : support macOS 11.2.3, Ubuntu 18.04 or higher, RockyOS 8 or higher, Arch Linux, Alpine Linux
// =======================================

package compliance

import (
	"context"

	"github.com/parkjunhong/secaudit/src/internal/sysenv"
)

type ruleFunc func(ctx context.Context, cfs ComplianceFS, runner sysenv.CommandRunner) CheckResult

// AllRules는 6대 도메인 42개 전체 컴플라이언스 규칙 목록을 반환합니다.
func allRules() []ruleFunc {
	var all []ruleFunc
	all = append(all, acctRules()...)
	all = append(all, sshRules()...)
	all = append(all, fsRules()...)
	all = append(all, netRules()...)
	all = append(all, svcRules()...)
	all = append(all, logRules()...)
	return all
}

// Run은 선택된 프로파일(kisa, cis, all)에 해당하는 컴플라이언스 규칙을 실행하고 종합 점수 요약을 반환합니다.
func Run(ctx context.Context, profiles []string, cfs ComplianceFS, runner sysenv.CommandRunner) ([]CheckResult, *Summary) {
	if ctx == nil {
		ctx = context.Background()
	}
	if cfs == nil {
		cfs = OSFS{}
	}
	if runner == nil {
		runner = sysenv.ExecRunner{}
	}

	var results []CheckResult
	for _, fn := range allRules() {
		if ctx.Err() != nil {
			break
		}
		res := fn(ctx, cfs, runner)
		if matchesAnyProfile(res.Meta.Profiles, profiles) {
			results = append(results, res)
		}
	}
	return results, ComputeSummary(results)
}
