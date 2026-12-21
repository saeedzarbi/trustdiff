package handlers

import (
	"encoding/json"
	"net/http"
)

type Listing struct {
	ID      string `json:"id"`
	OwnerID string `json:"owner_id"`
	Title   string `json:"title"`
}

func UpdateListing(w http.ResponseWriter, r *http.Request) {
	userID := r.Context().Value("user_id").(string)
	var req Listing
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	listing := Listing{ID: req.ID, OwnerID: "other-user", Title: "seed"}
	if listing.OwnerID != userID {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	listing.Title = req.Title
	w.WriteHeader(http.StatusOK)
}