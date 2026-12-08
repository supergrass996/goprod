package main

import (
	"context"
	"net/http"
	"strings"
)

// contextKey — собственный тип ключа контекста.
// Закрывает замечание staticcheck о строковых ключах: ключи разных типов
// никогда не конфликтуют между пакетами.
type contextKey string

const (
	userIDKey   contextKey = "userID"
	claimsKey   contextKey = "claims"
)

// AuthMiddleware проверяет JWT токен и устанавливает контекст пользователя
func AuthMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		authHeader := r.Header.Get("Authorization")
		if authHeader == "" {
			sendErrorResponse(w, "Missing authorization header", http.StatusUnauthorized)
			return
		}

		// Проверяем схему Bearer без учёта регистра
		const scheme = "bearer "
		if !strings.HasPrefix(strings.ToLower(authHeader), scheme) {
			sendErrorResponse(w, "Invalid authorization format, expected 'Bearer <token>'", http.StatusUnauthorized)
			return
		}

		tokenString := strings.TrimSpace(authHeader[len(scheme):])
		if tokenString == "" {
			sendErrorResponse(w, "Missing token", http.StatusUnauthorized)
			return
		}

		claims, err := ValidateToken(tokenString)
		if err != nil {
			sendErrorResponse(w, "Invalid token", http.StatusUnauthorized)
			return
		}

		// Кладём и userID, и полные claims — обработчикам доступен весь пользователь
		ctx := context.WithValue(r.Context(), userIDKey, claims.UserID)
		ctx = context.WithValue(ctx, claimsKey, claims)

		next.ServeHTTP(w, r.WithContext(ctx))
	}
}

// GetUserIDFromContext извлекает ID пользователя из контекста
func GetUserIDFromContext(r *http.Request) (int, bool) {
	userID, ok := r.Context().Value(userIDKey).(int)
	return userID, ok
}
