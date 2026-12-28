package httpapi

import (
	"math"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const (
	accessLifetime = 15 * time.Minute
	accessAudience = "symphony-api"
	accessIssuer   = "identity-service"
	maxSafeInteger = 1<<53 - 1
)

// Keep the wire format aligned with Gateway before jwt converts dates to seconds.
func integerDate(value any) (int64, bool) {
	seconds, numeric := value.(float64)
	if !numeric || math.Trunc(seconds) != seconds || math.Abs(seconds) > maxSafeInteger {
		return 0, false
	}
	return int64(seconds), true
}

func validLifetime(claims jwt.MapClaims) bool {
	issued, hasIssue := integerDate(claims["iat"])
	expires, hasExpiry := integerDate(claims["exp"])
	if !hasIssue || !hasExpiry || expires <= issued {
		return false
	}
	if notBefore, present := claims["nbf"]; present {
		if _, valid := integerDate(notBefore); !valid {
			return false
		}
	}
	return expires-issued <= int64(accessLifetime/time.Second)
}

func verifyAccess(raw string, lookup jwt.Keyfunc) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}
	token, err := jwt.ParseWithClaims(raw, claims, lookup,
		jwt.WithValidMethods([]string{"ES256"}),
		jwt.WithIssuer(accessIssuer),
		jwt.WithAudience(accessAudience),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
	)
	if err != nil {
		return nil, err
	}
	if token == nil || !token.Valid || claims["aud"] != accessAudience || !validLifetime(claims) {
		return nil, jwt.ErrTokenInvalidClaims
	}
	return claims, nil
}
