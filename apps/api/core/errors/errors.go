package apierrors

import (
	"errors"
	"fmt"
	"net/http"
)

// Error codes used throughout the platform.
const (
	ErrCodeNotFound           = "NOT_FOUND"
	ErrCodeUnauthorized       = "UNAUTHORIZED"
	ErrCodeForbidden          = "FORBIDDEN"
	ErrCodeBadRequest         = "BAD_REQUEST"
	ErrCodeInternal           = "INTERNAL_ERROR"
	ErrCodeConflict           = "CONFLICT"
	ErrCodeServiceUnavailable = "SERVICE_UNAVAILABLE"
	ErrCodeOrchestration      = "ORCHESTRATION_ERROR"
	ErrCodeTelemetry          = "TELEMETRY_ERROR"
	ErrCodeHoneypot           = "HONEYPOT_ERROR"
)

// APIError is a structured application error that carries HTTP status and domain context.
type APIError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Detail  string `json:"detail,omitempty"`
	Status  int    `json:"-"`
	Err     error  `json:"-"`
}

func (e *APIError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("[%s] %s: %v", e.Code, e.Message, e.Err)
	}
	return fmt.Sprintf("[%s] %s", e.Code, e.Message)
}

func (e *APIError) Unwrap() error {
	return e.Err
}

// New constructs an APIError.
func New(status int, code, message string, err error) *APIError {
	return &APIError{Status: status, Code: code, Message: message, Err: err}
}

// Common error constructors.

func NotFound(resource string) *APIError {
	return New(http.StatusNotFound, ErrCodeNotFound, fmt.Sprintf("%s not found", resource), nil)
}

func BadRequest(detail string) *APIError {
	return New(http.StatusBadRequest, ErrCodeBadRequest, detail, nil)
}

func Internal(err error) *APIError {
	return New(http.StatusInternalServerError, ErrCodeInternal, "an internal error occurred", err)
}

func Conflict(resource string) *APIError {
	return New(http.StatusConflict, ErrCodeConflict, fmt.Sprintf("%s already exists", resource), nil)
}

func OrchestrationError(detail string, err error) *APIError {
	return New(http.StatusInternalServerError, ErrCodeOrchestration, detail, err)
}

func HoneypotError(detail string, err error) *APIError {
	return New(http.StatusInternalServerError, ErrCodeHoneypot, detail, err)
}

func ServiceUnavailable(detail string) *APIError {
	return New(http.StatusServiceUnavailable, ErrCodeServiceUnavailable, detail, nil)
}

// IsNotFound checks if an error is a not-found API error.
func IsNotFound(err error) bool {
	var apiErr *APIError
	if errors.As(err, &apiErr) {
		return apiErr.Status == http.StatusNotFound
	}
	return false
}
