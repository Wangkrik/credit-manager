package plugin

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"
	"github.com/yuluo688/credit-manager/internal/store"
)

func requestScopedError(err error, status int) *pluginabi.Error {
	// Newer hosts recognize this ABI code and skip upstream credential cooldown
	// for failures caused by the caller's Key or request.
	return pluginabi.NewError("request_scoped", err.Error(), status)
}

func admissionError(err error) *pluginabi.Error {
	switch {
	case errors.Is(err, store.ErrModelDisabled), errors.Is(err, store.ErrModelNotAllowed),
		errors.Is(err, store.ErrPricingRuleNotFound):
		return requestScopedError(err, http.StatusForbidden)
	case errors.Is(err, store.ErrInvalidArgument):
		return requestScopedError(err, http.StatusBadRequest)
	case errors.Is(err, store.ErrPluginKeyNotFound), errors.Is(err, store.ErrPluginKeyDisabled),
		errors.Is(err, store.ErrPluginKeyRevoked), errors.Is(err, store.ErrPluginKeyExpired),
		errors.Is(err, store.ErrCallerDisabled), errors.Is(err, store.ErrCallerNotFound):
		return requestScopedError(err, http.StatusUnauthorized)
	case errors.Is(err, store.ErrConcurrentLimit), errors.Is(err, store.ErrInsufficientQuota),
		errors.Is(err, store.ErrDailyQuotaExceeded), errors.Is(err, store.ErrWeeklyQuotaExceeded),
		errors.Is(err, store.ErrMonthlyQuotaExceeded), errors.Is(err, store.ErrTotalTokenLimitExceeded),
		errors.Is(err, store.ErrDailyTokenLimitExceeded), errors.Is(err, store.ErrWeeklyTokenLimitExceeded),
		errors.Is(err, store.ErrMonthlyTokenLimitExceeded):
		return requestScopedError(err, http.StatusTooManyRequests)
	default:
		return pluginabi.NewError("admission_failed", err.Error(), http.StatusInternalServerError)
	}
}

func executorErrorEnvelope(detail *pluginabi.Error) ([]byte, error) {
	return json.Marshal(envelope{OK: false, Error: detail})
}

func upstreamError(err error) *pluginabi.Error {
	var detail *pluginabi.Error
	if errors.As(err, &detail) && detail.HTTPStatus >= 400 && detail.HTTPStatus <= 599 {
		return detail
	}
	return pluginabi.NewError("upstream_error", err.Error(), http.StatusBadGateway)
}

func upstreamHTTPError(status int, headers http.Header, message string) *pluginabi.Error {
	detail := pluginabi.NewError("upstream_error", message, status)
	if seconds, err := strconv.Atoi(strings.TrimSpace(headers.Get("Retry-After"))); err == nil && seconds > 0 {
		detail.RetryAfterSeconds = seconds
	}
	return detail
}
