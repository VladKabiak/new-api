package controller

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/setting"
	"github.com/QuantumNous/new-api/setting/operation_setting"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const trybitTestSecret = "trybit-test-secret"

func signTrybitToken(t *testing.T, secret string, method jwt.SigningMethod, claims jwt.Claims) string {
	t.Helper()
	token := jwt.NewWithClaims(method, claims)
	var key any = []byte(secret)
	if method == jwt.SigningMethodNone {
		key = jwt.UnsafeAllowNoneSignatureType
	}
	signed, err := token.SignedString(key)
	require.NoError(t, err)
	return signed
}

func trybitTokenClaims(invoiceId string, expiresIn time.Duration) jwt.Claims {
	return &trybitCallbackClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(expiresIn)),
		},
		Id: invoiceId,
	}
}

func TestVerifyTrybitCallbackToken(t *testing.T) {
	cases := []struct {
		name      string
		token     func(t *testing.T) string
		invoiceId string
		wantErr   string
	}{
		{
			name: "accepts a token bound to the callback invoice",
			token: func(t *testing.T) string {
				return signTrybitToken(t, trybitTestSecret, jwt.SigningMethodHS256, trybitTokenClaims("3ZTNHA3W", 5*time.Minute))
			},
			invoiceId: "3ZTNHA3W",
		},
		{
			name: "accepts a prefixed invoice id on either side",
			token: func(t *testing.T) string {
				return signTrybitToken(t, trybitTestSecret, jwt.SigningMethodHS256, trybitTokenClaims("INV-3ZTNHA3W", 5*time.Minute))
			},
			invoiceId: "3ZTNHA3W",
		},
		{
			name: "rejects a token signed with another secret",
			token: func(t *testing.T) string {
				return signTrybitToken(t, "other-secret", jwt.SigningMethodHS256, trybitTokenClaims("3ZTNHA3W", 5*time.Minute))
			},
			invoiceId: "3ZTNHA3W",
			wantErr:   "token rejected",
		},
		{
			name: "rejects an unsigned token",
			token: func(t *testing.T) string {
				return signTrybitToken(t, trybitTestSecret, jwt.SigningMethodNone, trybitTokenClaims("3ZTNHA3W", 5*time.Minute))
			},
			invoiceId: "3ZTNHA3W",
			wantErr:   "token rejected",
		},
		{
			name: "rejects an expired token",
			token: func(t *testing.T) string {
				return signTrybitToken(t, trybitTestSecret, jwt.SigningMethodHS256, trybitTokenClaims("3ZTNHA3W", -2*time.Minute))
			},
			invoiceId: "3ZTNHA3W",
			wantErr:   "token rejected",
		},
		{
			name: "rejects a token without an expiry",
			token: func(t *testing.T) string {
				return signTrybitToken(t, trybitTestSecret, jwt.SigningMethodHS256, &trybitCallbackClaims{Id: "3ZTNHA3W"})
			},
			invoiceId: "3ZTNHA3W",
			wantErr:   "token rejected",
		},
		{
			name: "rejects a token that outlives the replay window",
			token: func(t *testing.T) string {
				return signTrybitToken(t, trybitTestSecret, jwt.SigningMethodHS256, trybitTokenClaims("3ZTNHA3W", 24*time.Hour))
			},
			invoiceId: "3ZTNHA3W",
			wantErr:   "token expiry out of range",
		},
		{
			name: "rejects a token that binds no invoice",
			token: func(t *testing.T) string {
				return signTrybitToken(t, trybitTestSecret, jwt.SigningMethodHS256, trybitTokenClaims("", 5*time.Minute))
			},
			invoiceId: "3ZTNHA3W",
			wantErr:   "token carries no invoice id",
		},
		{
			name: "rejects a token issued for another invoice",
			token: func(t *testing.T) string {
				return signTrybitToken(t, trybitTestSecret, jwt.SigningMethodHS256, trybitTokenClaims("OTHER123", 5*time.Minute))
			},
			invoiceId: "3ZTNHA3W",
			wantErr:   "does not match callback invoice id",
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			req := &trybitNotifyRequest{
				Status:    trybitStatusSuccess,
				InvoiceId: testCase.invoiceId,
				OrderId:   "TRYBIT-1-1787930619786-qho0pq",
				Token:     testCase.token(t),
			}

			err := verifyTrybitCallbackToken(trybitTestSecret, req)

			if testCase.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), testCase.wantErr)
		})
	}
}

func TestNormalizeTrybitInvoiceId(t *testing.T) {
	assert.Equal(t, "3ZTNHA3W", normalizeTrybitInvoiceId("INV-3ZTNHA3W"))
	assert.Equal(t, "3ZTNHA3W", normalizeTrybitInvoiceId("3ZTNHA3W"))
	assert.Equal(t, "", normalizeTrybitInvoiceId(""))
}

func TestTrybitOrderCreditsTheQuotedQuantityOnce(t *testing.T) {
	general := operation_setting.GetGeneralSetting()
	payment := operation_setting.GetPaymentSetting()
	oldDB, oldLog, oldRedis := model.DB, model.LOG_DB, common.RedisEnabled
	oldType, oldLogType := common.MainDatabaseType(), common.LogDatabaseType()
	oldDisplay, oldQuotaPerUnit := general.QuotaDisplayType, common.QuotaPerUnit
	oldUnitPrice, oldDiscount := setting.TrybitUnitPrice, payment.AmountDiscount
	t.Cleanup(func() {
		model.DB, model.LOG_DB, common.RedisEnabled = oldDB, oldLog, oldRedis
		common.SetDatabaseTypes(oldType, oldLogType)
		general.QuotaDisplayType, common.QuotaPerUnit = oldDisplay, oldQuotaPerUnit
		setting.TrybitUnitPrice, payment.AmountDiscount = oldUnitPrice, oldDiscount
	})

	db := setupModelListControllerTestDB(t)
	require.NoError(t, db.AutoMigrate(&model.TopUp{}, &model.Log{}))
	common.QuotaPerUnit = 500000
	setting.TrybitUnitPrice = 2
	payment.AmountDiscount = nil

	for i, testCase := range []struct {
		name        string
		displayType string
		amount      int64
		wantQuota   int
		wantMoney   float64
	}{
		{"whole units in tokens", operation_setting.QuotaDisplayTypeTokens, 2500000, 2500000, 10},
		{"fractional units in tokens", operation_setting.QuotaDisplayTypeTokens, 2600000, 2600000, 10.4},
		{"below one unit in tokens", operation_setting.QuotaDisplayTypeTokens, 100000, 100000, 0.4},
		{"currency amount", operation_setting.QuotaDisplayTypeUSD, 5, 2500000, 10},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			general.QuotaDisplayType = testCase.displayType
			user := model.User{Username: fmt.Sprintf("trybit-%d", i), AffCode: fmt.Sprintf("trybit-%d", i), Group: "default"}
			require.NoError(t, db.Create(&user).Error)

			quantity, err := parseTopUpQuantity(testCase.amount)
			require.NoError(t, err)
			money := quantity.trybitMoney("default")
			assert.Equal(t, testCase.wantMoney, money)

			tradeNo := fmt.Sprintf("TRYBIT-%d", i)
			require.NoError(t, quantity.pendingOrder(user.Id, tradeNo, model.PaymentProviderTrybit, model.PaymentMethodTrybit, money).Insert())
			require.NoError(t, model.BindTopUpProviderRef(tradeNo, "INV-1", 1))

			// A price or unit change after checkout must not alter the agreed credit.
			common.QuotaPerUnit = 1
			t.Cleanup(func() { common.QuotaPerUnit = 500000 })
			for _, wantDone := range []bool{false, true} {
				alreadyDone, err := model.RechargeTrybit(tradeNo, "127.0.0.1")
				require.NoError(t, err)
				assert.Equal(t, wantDone, alreadyDone)
				require.NoError(t, db.First(&user, user.Id).Error)
				assert.Equal(t, testCase.wantQuota, user.Quota)
			}
		})
	}
}

func TestTrybitNotifyRequestsRedeliveryWhenOrderLookupFails(t *testing.T) {
	oldDB, oldLog, oldRedis := model.DB, model.LOG_DB, common.RedisEnabled
	oldType, oldLogType := common.MainDatabaseType(), common.LogDatabaseType()
	oldEnabled, oldKey, oldSecret, oldShop := setting.TrybitEnabled, setting.TrybitApiKey, setting.TrybitSecretKey, setting.TrybitShopId
	t.Cleanup(func() {
		model.DB, model.LOG_DB, common.RedisEnabled = oldDB, oldLog, oldRedis
		common.SetDatabaseTypes(oldType, oldLogType)
		setting.TrybitEnabled, setting.TrybitApiKey, setting.TrybitSecretKey, setting.TrybitShopId = oldEnabled, oldKey, oldSecret, oldShop
	})
	confirmPaymentComplianceForTest(t)
	setting.TrybitEnabled, setting.TrybitApiKey, setting.TrybitSecretKey, setting.TrybitShopId = true, "key", trybitTestSecret, "shop"
	db := setupModelListControllerTestDB(t)
	notify := func() int {
		body, err := common.Marshal(gin.H{
			"status": trybitStatusSuccess, "invoice_id": "3ZTNHA3W", "order_id": "TRYBIT-missing",
			"token": signTrybitToken(t, trybitTestSecret, jwt.SigningMethodHS256, trybitTokenClaims("3ZTNHA3W", 5*time.Minute)),
		})
		require.NoError(t, err)
		engine := gin.New()
		engine.POST("/notify", TrybitNotify)
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(http.MethodPost, "/notify", bytes.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		engine.ServeHTTP(recorder, request)
		return recorder.Code
	}

	require.NoError(t, db.Migrator().DropTable(&model.TopUp{}))
	assert.Equal(t, http.StatusInternalServerError, notify())
	require.NoError(t, db.AutoMigrate(&model.TopUp{}))
	assert.Equal(t, http.StatusOK, notify())
}
