;; enduring-docket-platform - Immutable data registry with access governance

;; ========================================
;; DEPLOYMENT AUTHORITY
;; ========================================
(define-constant DEPLOYMENT_AUTHORITY tx-sender)

;; ========================================
;; ERROR DEFINITIONS
;; ========================================
(define-constant ERR_ENTRY_NOT_FOUND (err u401))
(define-constant ERR_ENTRY_EXISTS (err u402)) 
(define-constant ERR_TITLE_VALIDATION (err u403))
(define-constant ERR_VALUE_OUT_OF_RANGE (err u404))
(define-constant ERR_ACCESS_DENIED (err u405))
(define-constant ERR_CATEGORY_VALIDATION (err u406))
(define-constant ERR_OPERATION_FORBIDDEN (err u407))
(define-constant ERR_AUTHORIZATION_REQUIRED (err u408))
(define-constant ERR_VALIDATION_ERROR (err u409))
(define-constant ERR_INVALID_PRINCIPAL (err u410))
(define-constant ERR_WATCHER_EXISTS (err u411))
(define-constant ERR_WATCHER_NOT_FOUND (err u412))

;; ========================================
;; COUNTER VARIABLES
;; ========================================
(define-data-var entry-increment-counter uint u0)

;; ========================================
;; DATA STRUCTURES
;; ========================================

(define-map vault-entries
  { entry-id: uint }
  {
    title: (string-ascii 64),
    owner: principal,
    value: uint,
    creation-block: uint,
    category: (string-ascii 32),
    description: (string-ascii 128),
    tags: (list 10 (string-ascii 32))
  }
)

(define-map access-registry
  { entry-id: uint, accessor: principal }
  { 
    authorized: bool,
    authorized-by: principal,
    authorization-block: uint
  }
)

(define-map watcher-registry
  { watcher: principal, entry-id: uint }
  {
    start-block: uint,
    last-update: uint
  }
)

;; ========================================
;; PUBLIC FUNCTIONS - OWNERSHIP TRANSFER
;; ========================================

(define-public (transfer-entry-ownership (entry-id uint) (new-owner principal))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-entry-owner entry-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq new-owner tx-sender)) ERR_VALIDATION_ERROR)
    (asserts! (valid-principal new-owner) ERR_INVALID_PRINCIPAL)

    (map-set vault-entries
      { entry-id: entry-id }
      (merge entry-record { owner: new-owner })
    )

    (map-set access-registry
      { entry-id: entry-id, accessor: new-owner }
      {
        authorized: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; PUBLIC FUNCTIONS - ACCESS CONTROL
;; ========================================

(define-public (authorize-accessor (entry-id uint) (accessor principal))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-entry-owner entry-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq accessor tx-sender)) ERR_VALIDATION_ERROR)

    (map-set access-registry
      { entry-id: entry-id, accessor: accessor }
      { 
        authorized: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (revoke-accessor (entry-id uint) (accessor principal))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
      (access-record (unwrap! (map-get? access-registry { entry-id: entry-id, accessor: accessor }) ERR_ACCESS_DENIED))
    )
    (asserts! (entry-exists entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-entry-owner entry-id tx-sender) ERR_ACCESS_DENIED)
    (asserts! (not (is-eq accessor tx-sender)) ERR_VALIDATION_ERROR)

    (map-delete access-registry { entry-id: entry-id, accessor: accessor })
    (if (watcher-enabled entry-id accessor)
      (map-delete watcher-registry { watcher: accessor, entry-id: entry-id })
      true
    )
    (ok true)
  )
)

;; ========================================
;; PUBLIC FUNCTIONS - WATCHER MANAGEMENT
;; ========================================

(define-public (enable-entry-watcher (entry-id uint))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (has-access entry-id tx-sender) ERR_AUTHORIZATION_REQUIRED)
    (asserts! (not (watcher-enabled entry-id tx-sender)) ERR_WATCHER_EXISTS)

    (map-insert watcher-registry
      { watcher: tx-sender, entry-id: entry-id }
      {
        start-block: block-height,
        last-update: block-height
      }
    )
    (ok true)
  )
)

(define-public (disable-entry-watcher (entry-id uint))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (watcher-enabled entry-id tx-sender) ERR_WATCHER_NOT_FOUND)

    (map-delete watcher-registry { watcher: tx-sender, entry-id: entry-id })
    (ok true)
  )
)

;; ========================================
;; PUBLIC FUNCTIONS - VERIFICATION
;; ========================================

(define-public (perform-layered-verification (entry-id uint) (verification-code uint) (operation-type (string-ascii 32)))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
      (access-record (unwrap! (map-get? access-registry { entry-id: entry-id, accessor: tx-sender }) ERR_AUTHORIZATION_REQUIRED))
      (computed-hash (+ entry-id block-height (get value entry-record)))
    )
    (asserts! (entry-exists entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (has-access entry-id tx-sender) ERR_AUTHORIZATION_REQUIRED)
    (asserts! (> (len operation-type) u0) ERR_TITLE_VALIDATION)
    (asserts! (< (len operation-type) u33) ERR_TITLE_VALIDATION)
    (asserts! (> verification-code u0) ERR_VALIDATION_ERROR)

    (asserts! (is-eq (mod computed-hash u1000) (mod verification-code u1000)) ERR_VALIDATION_ERROR)

    (map-set access-registry
      { entry-id: entry-id, accessor: tx-sender }
      (merge access-record { authorization-block: block-height })
    )

    (ok computed-hash)
  )
)

(define-public (create-audit-trail (entry-id uint) (access-type (string-ascii 32)) (notes (string-ascii 96)))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (has-access entry-id tx-sender) ERR_AUTHORIZATION_REQUIRED)
    (asserts! (> (len access-type) u0) ERR_TITLE_VALIDATION)
    (asserts! (< (len access-type) u33) ERR_TITLE_VALIDATION)
    (asserts! (> (len notes) u0) ERR_TITLE_VALIDATION)
    (asserts! (< (len notes) u97) ERR_TITLE_VALIDATION)

    (map-set access-registry
      { entry-id: entry-id, accessor: tx-sender }
      { 
        authorized: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )

    (ok block-height)
  )
)

(define-public (validate-entry-integrity (entry-id uint))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
      (owner-access (map-get? access-registry { entry-id: entry-id, accessor: (get owner entry-record) }))
    )
    (asserts! (entry-exists entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-entry-owner entry-id tx-sender) ERR_ACCESS_DENIED)

    (asserts! (is-some owner-access) ERR_AUTHORIZATION_REQUIRED)
    (asserts! (and (> (len (get title entry-record)) u0) (< (len (get title entry-record)) u65)) ERR_TITLE_VALIDATION)
    (asserts! (and (> (get value entry-record) u0) (< (get value entry-record) u1000000000)) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (and (> (len (get category entry-record)) u0) (< (len (get category entry-record)) u33)) ERR_CATEGORY_VALIDATION)
    (asserts! (and (> (len (get description entry-record)) u0) (< (len (get description entry-record)) u129)) ERR_TITLE_VALIDATION)
    (asserts! (validate-tag-list (get tags entry-record)) ERR_TITLE_VALIDATION)

    (ok true)
  )
)

;; ========================================
;; PUBLIC FUNCTIONS - ADMINISTRATIVE
;; ========================================

(define-public (admin-override-ownership (entry-id uint) (new-owner principal) (reason (string-ascii 64)))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender DEPLOYMENT_AUTHORITY) ERR_ACCESS_DENIED)
    (asserts! (entry-exists entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (valid-principal new-owner) ERR_INVALID_PRINCIPAL)
    (asserts! (> (len reason) u0) ERR_TITLE_VALIDATION)
    (asserts! (< (len reason) u65) ERR_TITLE_VALIDATION)
    (asserts! (not (is-eq new-owner (get owner entry-record))) ERR_VALIDATION_ERROR)

    (map-set vault-entries
      { entry-id: entry-id }
      (merge entry-record { owner: new-owner })
    )

    (map-set access-registry
      { entry-id: entry-id, accessor: new-owner }
      {
        authorized: true,
        authorized-by: DEPLOYMENT_AUTHORITY,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)

(define-public (reset-all-access (entry-id uint))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-entry-owner entry-id tx-sender) ERR_ACCESS_DENIED)

    (map-set access-registry
      { entry-id: entry-id, accessor: tx-sender }
      { 
        authorized: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (ok true)
  )
)


;; ========================================
;; INTERNAL VALIDATORS
;; ========================================

(define-private (entry-exists (entry-id uint))
  (is-some (map-get? vault-entries { entry-id: entry-id }))
)

(define-private (is-entry-owner (entry-id uint) (caller principal))
  (match (map-get? vault-entries { entry-id: entry-id })
    entry-record (is-eq (get owner entry-record) caller)
    false
  )
)

(define-private (valid-principal (caller principal))
  (not (is-eq caller 'ST000000000000000000002AMW42H))
)

(define-private (has-access (entry-id uint) (accessor principal))
  (match (map-get? access-registry { entry-id: entry-id, accessor: accessor })
    access-record (get authorized access-record)
    false
  )
)

(define-private (watcher-enabled (entry-id uint) (watcher principal))
  (is-some (map-get? watcher-registry { watcher: watcher, entry-id: entry-id }))
)

;; ========================================
;; TAG VALIDATORS
;; ========================================

(define-private (validate-single-tag (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

(define-private (validate-tag-list (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter validate-single-tag tags)) (len tags))
  )
)

;; ========================================
;; READ-ONLY FUNCTIONS
;; ========================================

(define-read-only (get-watcher-status (entry-id uint))
  (ok (watcher-enabled entry-id tx-sender))
)

(define-read-only (get-access-status (entry-id uint) (accessor principal))
  (ok (has-access entry-id accessor))
)

;; ========================================
;; PUBLIC FUNCTIONS - ENTRY MANAGEMENT
;; ========================================

(define-public (create-vault-entry (title (string-ascii 64)) (value uint) (category (string-ascii 32)) 
                                      (description (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (new-entry-id (+ (var-get entry-increment-counter) u1))
    )
    (asserts! (> (len title) u0) ERR_TITLE_VALIDATION)
    (asserts! (< (len title) u65) ERR_TITLE_VALIDATION)
    (asserts! (> value u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (< value u1000000000) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len category) u0) ERR_CATEGORY_VALIDATION)
    (asserts! (< (len category) u33) ERR_CATEGORY_VALIDATION)
    (asserts! (> (len description) u0) ERR_TITLE_VALIDATION)
    (asserts! (< (len description) u129) ERR_TITLE_VALIDATION)
    (asserts! (validate-tag-list tags) ERR_TITLE_VALIDATION)

    (map-insert vault-entries
      { entry-id: new-entry-id }
      {
        title: title,
        owner: tx-sender,
        value: value,
        creation-block: block-height,
        category: category,
        description: description,
        tags: tags
      }
    )

    (map-insert access-registry
      { entry-id: new-entry-id, accessor: tx-sender }
      { 
        authorized: true,
        authorized-by: tx-sender,
        authorization-block: block-height
      }
    )
    (var-set entry-increment-counter new-entry-id)
    (ok new-entry-id)
  )
)

(define-public (update-vault-entry (entry-id uint) (new-title (string-ascii 64)) (new-value uint) 
                                           (new-category (string-ascii 32)) (new-description (string-ascii 128)) 
                                           (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get owner entry-record) tx-sender) ERR_ACCESS_DENIED)
    (asserts! (> (len new-title) u0) ERR_TITLE_VALIDATION)
    (asserts! (< (len new-title) u65) ERR_TITLE_VALIDATION)
    (asserts! (> new-value u0) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (< new-value u1000000000) ERR_VALUE_OUT_OF_RANGE)
    (asserts! (> (len new-category) u0) ERR_CATEGORY_VALIDATION)
    (asserts! (< (len new-category) u33) ERR_CATEGORY_VALIDATION)
    (asserts! (> (len new-description) u0) ERR_TITLE_VALIDATION)
    (asserts! (< (len new-description) u129) ERR_TITLE_VALIDATION)
    (asserts! (validate-tag-list new-tags) ERR_TITLE_VALIDATION)

    (map-set vault-entries
      { entry-id: entry-id }
      (merge entry-record { 
        title: new-title, 
        value: new-value, 
        category: new-category, 
        description: new-description, 
        tags: new-tags 
      })
    )
    (ok true)
  )
)

(define-public (delete-vault-entry (entry-id uint))
  (let
    (
      (entry-record (unwrap! (map-get? vault-entries { entry-id: entry-id }) ERR_ENTRY_NOT_FOUND))
    )
    (asserts! (entry-exists entry-id) ERR_ENTRY_NOT_FOUND)
    (asserts! (is-eq (get owner entry-record) tx-sender) ERR_ACCESS_DENIED)

    (map-delete vault-entries { entry-id: entry-id })
    (ok true)
  )
)


