package database

import "time"

// UserRole represents the role of a user
type UserRole string

const (
	RoleAdmin  UserRole = "admin"
	RoleNormal UserRole = "normal"
)

// User represents an admin user
type User struct {
	ID        uint      `json:"id" gorm:"primaryKey;autoIncrement"`
	Username  string    `json:"username" gorm:"type:varchar(50);uniqueIndex"`
	Password  string    `json:"-" gorm:"not null"` // Password is not exposed in JSON
	Role      UserRole  `json:"role" gorm:"not null;default:'normal'"`
	IsActive  bool      `json:"isActive" gorm:"not null;default:true"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// Tenant represents a tenant in the system
type Tenant struct {
	ID          uint      `json:"id" gorm:"primaryKey;autoIncrement"`
	Name        string    `json:"name" gorm:"type:varchar(50);uniqueIndex"`
	Prefix      string    `json:"prefix" gorm:"type:varchar(50);uniqueIndex"`
	Description string    `json:"description" gorm:"type:varchar(255)"`
	IsActive    bool      `json:"isActive" gorm:"not null;default:true"`
	CreatedAt   time.Time `json:"createdAt"`
	UpdatedAt   time.Time `json:"updatedAt"`
}

// UserTenant represents the relationship between a user and a tenant
type UserTenant struct {
	ID        uint      `json:"id" gorm:"primaryKey;autoIncrement"`
	UserID    uint      `json:"userId" gorm:"index:idx_user_tenant,unique;not null"`
	TenantID  uint      `json:"tenantId" gorm:"index:idx_user_tenant,unique;not null"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// AuditLog records authentication and token lifecycle events. Sensitive
// credentials are intentionally excluded; token_id may contain only an ID or
// an eight-character hash fingerprint for unknown tokens.
type AuditLog struct {
	ID        uint      `json:"id" gorm:"primaryKey;autoIncrement"`
	TS        time.Time `json:"ts" gorm:"index:idx_audit_ts;not null"`
	Event     string    `json:"event" gorm:"index:idx_audit_event;size:64;not null"`
	Result    string    `json:"result" gorm:"size:16;not null"`
	Reason    string    `json:"reason,omitempty" gorm:"size:64"`
	Actor     string    `json:"actor,omitempty" gorm:"size:128"`
	TokenID   string    `json:"tokenId,omitempty" gorm:"index:idx_audit_token;size:128"`
	ClientID  string    `json:"clientId,omitempty" gorm:"size:128"`
	Prefix    string    `json:"prefix,omitempty" gorm:"size:256"`
	Method    string    `json:"method,omitempty" gorm:"size:16"`
	Path      string    `json:"path,omitempty" gorm:"size:512"`
	IP        string    `json:"ip,omitempty" gorm:"index:idx_audit_ip;size:128"`
	Country   string    `json:"country,omitempty" gorm:"size:8"`
	UserAgent string    `json:"userAgent,omitempty" gorm:"size:256"`
	Source    string    `json:"source,omitempty" gorm:"size:32"`
	Detail    string    `json:"detail,omitempty" gorm:"type:text"`
}
