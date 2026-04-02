package redis

import (
	"context"
	"time"

	"github.com/redis/go-redis/v9"
)

type BlacklistRepository struct {
	client *redis.Client
}

func NewBlacklistRepository(client *redis.Client) *BlacklistRepository {
	return &BlacklistRepository{
		client: client,
	}
}

func (r *BlacklistRepository) Add(ctx context.Context, token string, ttl time.Duration) error {
	return r.client.Set(ctx, "blacklist:"+token, "1", ttl).Err()
}

func (r *BlacklistRepository) IsBlackListed(ctx context.Context, token string) (bool, error) {
	val, err := r.client.Exists(ctx, "blacklist:"+token).Result()

	if err != nil {
		return false, err
	}

	return val > 0, nil
}
