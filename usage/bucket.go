package usage

import "time"

// CountBucket puts a count of things such as tenants or members in a range.
func CountBucket(n int64) string {
	switch {
	case n <= 0:
		return "0"
	case n == 1:
		return "1"
	case n <= 5:
		return "2-5"
	case n <= 10:
		return "6-10"
	case n <= 25:
		return "11-25"
	case n <= 100:
		return "26-100"
	case n <= 1000:
		return "101-1000"
	default:
		return "1000+"
	}
}

// RecordsBucket puts a record count in a range.
func RecordsBucket(n int64) string {
	return log10Bucket(n, []string{"1-1K", "1K-10K", "10K-100K", "100K-1M", "1M-10M", "10M-100M", "100M-1B"}, "1B+", 1000)
}

// BytesBucket puts a byte count in a range.
func BytesBucket(n int64) string {
	return log10Bucket(n, []string{"<1MB", "1MB-10MB", "10MB-100MB", "100MB-1GB", "1GB-10GB", "10GB-100GB", "100GB-1TB"}, "1TB+", 1_000_000)
}

// DaysBucket puts a duration in a range of days.
func DaysBucket(d time.Duration) string {
	days := int64(d / (24 * time.Hour))
	switch {
	case days < 1:
		return "<1"
	case days <= 7:
		return "1-7"
	case days <= 30:
		return "8-30"
	case days <= 90:
		return "31-90"
	case days <= 365:
		return "91-365"
	default:
		return "365+"
	}
}

func log10Bucket(n int64, buckets []string, top string, first int64) string {
	if n <= 0 {
		return "0"
	}
	limit := first
	for _, bucket := range buckets {
		if n < limit {
			return bucket
		}
		limit *= 10
	}
	return top
}
