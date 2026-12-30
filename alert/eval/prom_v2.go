package eval

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/ccfos/nightingale/v6/dscache"
	"github.com/ccfos/nightingale/v6/models"
	"github.com/prometheus/common/model"
)

type seriesQueryFunc func(context.Context, interface{}) ([]models.DataResp, error)

func (arw *AlertRuleWorker) seriesQuery(rule *models.AlertRule, dsID int64) (seriesQueryFunc, bool) {
	if rule.Cate != models.PROMETHEUS {
		plug, ok := dscache.DsCache.Get(rule.Cate, dsID)
		if !ok {
			return nil, false
		}
		return plug.QueryData, true
	}

	client := arw.PromClients.GetCli(dsID)
	if client == nil {
		return nil, false
	}
	// Evaluate all refs at the same instant so joins and missing series use one snapshot.
	at := time.Now().Add(-time.Duration(rule.Delay) * time.Second)
	return func(ctx context.Context, query interface{}) ([]models.DataResp, error) {
		q, _ := query.(map[string]interface{})
		ref, _ := q["ref"].(string)
		expr, _ := q["query"].(string)
		expr = strings.TrimSpace(expr)
		if ref == "" || expr == "" {
			return nil, fmt.Errorf("Prometheus v2 query requires ref and query")
		}

		value, warnings, err := client.Query(ctx, expr, at)
		if err != nil {
			return nil, fmt.Errorf("query %s: %w", ref, err)
		}
		// Partial results must not replace the last complete snapshot.
		if len(warnings) > 0 {
			return nil, fmt.Errorf("query %s returned warnings: %v", ref, warnings)
		}
		switch value.(type) {
		case model.Vector, model.Matrix, *model.Scalar:
		default:
			return nil, fmt.Errorf("query %s returned unexpected result %T", ref, value)
		}

		points := models.ConvertAnomalyPoints(value)
		series := make([]models.DataResp, 0, len(points))
		for _, point := range points {
			series = append(series, models.DataResp{
				Ref:    ref,
				Query:  expr,
				Metric: point.Labels,
				Values: [][]float64{{float64(point.Timestamp), point.Value}},
			})
		}
		return series, nil
	}, true
}
