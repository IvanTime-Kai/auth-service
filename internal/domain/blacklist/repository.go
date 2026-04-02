package blacklist

import (
	"context"
	"time"
)

type Repository interface {
	Add(ctx context.Context, token string, ttl time.Duration) error
	IsBlackListed(ctx context.Context, token string) (bool, error)
}
