package msgconv

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/slack-go/slack"
	"maunium.net/go/mautrix/bridgev2"
	"maunium.net/go/mautrix/bridgev2/database"

	"go.mau.fi/mautrix-slack/pkg/msgconv/mrkdwn"
)

func testMessageConverter() *MessageConverter {
	return &MessageConverter{
		SlackMrkdwnParser: mrkdwn.New(&mrkdwn.Params{}),
	}
}

type testUserGroupClient struct {
	bridgev2.NetworkAPI
	handle      string
	requestedID string
}

func (tugc *testUserGroupClient) GetClient() *slack.Client {
	return nil
}

func (tugc *testUserGroupClient) GetEmoji(context.Context, string) (string, bool) {
	return "", false
}

func (tugc *testUserGroupClient) GetChannelInfoForMention(context.Context, string) (string, *bridgev2.Portal, error) {
	return "", nil, nil
}

func (tugc *testUserGroupClient) GetUserGroupInfoForMention(_ context.Context, userGroupID string) (string, []string, error) {
	tugc.requestedID = userGroupID
	return tugc.handle, []string{}, nil
}

func TestSlackBlocksToMatrixMessageUnfurlFallback(t *testing.T) {
	mc := testMessageConverter()
	part, err := mc.slackBlocksToMatrix(context.Background(), nil, nil, slack.Blocks{}, []slack.Attachment{{
		IsMsgUnfurl: true,
		AuthorID:    "U0123456789",
		AuthorName:  "alice",
		Text:        "hi",
		FromURL:     "https://example.com/archives/C123/p123",
		Footer:      "Posted in #general | Today at 8:26 AM | View message",
	}})
	if err != nil {
		t.Fatal(err)
	}
	if part.Content.Body == "" {
		t.Fatal("expected fallback text, got empty body")
	}
	if part.Content.Body != "> **alice**\n> hi" {
		t.Fatalf("unexpected body: %q", part.Content.Body)
	}
}

func TestSlackBlocksToMatrixMessageUnfurlWithPreviewFields(t *testing.T) {
	mc := testMessageConverter()
	attachment := slack.Attachment{
		IsMsgUnfurl: true,
		AuthorName:  "testbot",
		FromURL:     "https://example.slack.com/archives/C123/p123",
		OriginalURL: "https://example.slack.com/archives/C123/p123",
		Title:       "testbot in #general",
		Footer:      "Posted in #general | Yesterday at 10:38 AM | View message",
	}
	attachment.MessageBlocks = append(attachment.MessageBlocks, slack.MessageBlocks{})
	attachment.MessageBlocks[0].Message.Blocks = slack.Blocks{
		BlockSet: []slack.Block{
			slack.NewRichTextBlock("", slack.NewRichTextSection(
				slack.NewRichTextSectionTextElement("hi", nil),
			)),
		},
	}
	part, err := mc.slackBlocksToMatrix(context.Background(), nil, nil, slack.Blocks{}, []slack.Attachment{attachment})
	if err != nil {
		t.Fatal(err)
	}
	if len(part.Content.BeeperLinkPreviews) != 0 {
		t.Fatalf("expected no generic link previews, got %d", len(part.Content.BeeperLinkPreviews))
	}
	expectedBody := "> **testbot**\n> \n> hi\n> [_Posted in #general | Yesterday at 10:38 AM | View message_](https://example.slack.com/archives/C123/p123)"
	if part.Content.Body != expectedBody {
		t.Fatalf("unexpected body: %q", part.Content.Body)
	}
}

func TestSlackBlocksToMatrixMessageMention(t *testing.T) {
	mc := testMessageConverter()
	part, err := mc.slackBlocksToMatrix(context.Background(), nil, nil, slack.Blocks{
		BlockSet: []slack.Block{
			slack.NewRichTextBlock("", slack.NewRichTextSection(
				slack.NewRichTextSectionTextElement("take a look at ", nil),
				slack.NewRichTextSectionMessageMentionElement("C123", "1234567890.123456", "", "", "", nil),
				slack.NewRichTextSectionTextElement(" at", nil),
			)),
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if part.Content.Body != "take a look at message in #C123 at" {
		t.Fatalf("unexpected body: %q", part.Content.Body)
	}
}

func TestSlackBlocksToMatrixUserGroupMention(t *testing.T) {
	mc := testMessageConverter()
	client := &testUserGroupClient{handle: "platform-team"}
	ctx := context.WithValue(context.Background(), contextKeySource, &bridgev2.UserLogin{UserLogin: &database.UserLogin{ID: "ABC-DEF"}, Client: client})
	fmt.Println(ctx)
	part, err := mc.slackBlocksToMatrix(ctx, nil, nil, slack.Blocks{
		BlockSet: []slack.Block{
			slack.NewRichTextBlock("", slack.NewRichTextSection(
				slack.NewRichTextSectionTextElement("Hi ", nil),
				slack.NewRichTextSectionUserGroupElement("S123"),
			)),
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if client.requestedID != "S123" {
		t.Fatalf("unexpected requested ID: %q", client.requestedID)
	}
	if part.Content.Body != "Hi @platform-team" {
		t.Fatalf("unexpected body: %q", part.Content.Body)
	}
	if part.Content.FormattedBody != "" {
		t.Fatalf("unexpected formatted body: %q", part.Content.FormattedBody)
	}
}

func TestSlackBlocksToMatrixMessageMentionPermalink(t *testing.T) {
	mc := testMessageConverter()
	part, err := mc.slackBlocksToMatrix(context.Background(), nil, nil, slack.Blocks{
		BlockSet: []slack.Block{
			slack.NewRichTextBlock("", slack.NewRichTextSection(
				slack.NewRichTextSectionTextElement("take a look at ", nil),
				slack.NewRichTextSectionMessageMentionElement("", "", "", "testbot in #general", "https://example.slack.com/archives/C123/p1234567890123456", nil),
			)),
		},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if part.Content.Body != "take a look at [testbot in #general](https://example.slack.com/archives/C123/p1234567890123456)" {
		t.Fatalf("unexpected body: %q", part.Content.Body)
	}
	expectedHTML := `take a look at <a href="https://example.slack.com/archives/C123/p1234567890123456">testbot in #general</a>`
	if part.Content.FormattedBody != expectedHTML {
		t.Fatalf("unexpected formatted body: %q", part.Content.FormattedBody)
	}
}

// A message written in Slack with a table: text, the table, more text. Slack
// sends the table as a "table" block whose cells are rich text.
const slackTableMessage = `[
	{"type":"rich_text","elements":[{"type":"rich_text_section","elements":[{"type":"text","text":"The price difference:"}]}]},
	{"type":"table","rows":[
		[{"type":"rich_text","elements":[{"type":"rich_text_section","elements":[{"type":"text","text":"Sync","style":{"bold":true}}]}]},
		 {"type":"rich_text","elements":[{"type":"rich_text_section","elements":[{"type":"text","text":"Total"}]}]}],
		[{"type":"rich_text","elements":[{"type":"rich_text_section","elements":[{"type":"text","text":"Dec 1 <estimate>"}]}]},
		 {"type":"rich_text","elements":[{"type":"rich_text_section","elements":[{"type":"text","text":"$38,764.71"}]}]}]
	]},
	{"type":"rich_text","elements":[{"type":"rich_text_section","elements":[{"type":"text","text":"This looks good?"}]}]}
]`

func TestSlackTableBlockBecomesHTMLTable(t *testing.T) {
	var blocks slack.Blocks
	if err := json.Unmarshal([]byte(slackTableMessage), &blocks); err != nil {
		t.Fatal(err)
	}
	part, err := testMessageConverter().slackBlocksToMatrix(context.Background(), nil, nil, blocks, nil)
	if err != nil {
		t.Fatal(err)
	}
	html := part.Content.FormattedBody
	if strings.Contains(html, "unsupported") {
		t.Fatalf("table reported as unsupported: %q", html)
	}
	for _, want := range []string{
		"<table><thead><tr><th><strong>Sync</strong></th><th>Total</th></tr></thead>",
		"<tbody><tr><td>Dec 1 &lt;estimate&gt;</td><td>$38,764.71</td></tr></tbody></table>",
		"The price difference:",
		"This looks good?",
	} {
		if !strings.Contains(html, want) {
			t.Fatalf("formatted body lacks %q: %q", want, html)
		}
	}
	if strings.Contains(html, "<p><table>") {
		t.Fatalf("table wrapped in a paragraph: %q", html)
	}
	// The plain body keeps each row on its own line, its cells apart.
	if !strings.Contains(part.Content.Body, "Dec 1 <estimate> | $38,764.71 |") || !strings.Contains(part.Content.Body, "\nDec 1") {
		t.Fatalf("plain body runs the table together: %q", part.Content.Body)
	}
}

func TestSlackDataTableBlockBecomesHTMLTable(t *testing.T) {
	var blocks slack.Blocks
	if err := json.Unmarshal([]byte(`[{"type":"data_table","caption":"Costs","rows":[
		[{"type":"raw_text","text":"Item"},{"type":"raw_text","text":"Cost"}],
		[{"type":"raw_text","text":"Sync"},{"type":"raw_number","value":2672.27}]
	]}]`), &blocks); err != nil {
		t.Fatal(err)
	}
	part, err := testMessageConverter().slackBlocksToMatrix(context.Background(), nil, nil, blocks, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := "<table><caption>Costs</caption><thead><tr><th>Item</th><th>Cost</th></tr></thead><tbody><tr><td>Sync</td><td>2672.27</td></tr></tbody></table>"
	if !strings.Contains(part.Content.FormattedBody, want) {
		t.Fatalf("unexpected formatted body: %q", part.Content.FormattedBody)
	}
}

// Slack also sends plain cells in a table: raw_text, and raw_number, which
// shows its text when it has one and its value otherwise.
func TestSlackTableBlockKeepsPlainCells(t *testing.T) {
	var blocks slack.Blocks
	if err := json.Unmarshal([]byte(`[{"type":"table","rows":[
		[{"type":"raw_text","text":"Item"},{"type":"raw_text","text":"Cost"}],
		[{"type":"raw_text","text":"Standard"},{"type":"raw_text","text":"$42.00"}],
		[{"type":"rich_text","elements":[{"type":"rich_text_section","elements":[{"type":"text","text":"Rich"}]}]},{"type":"raw_number","value":7.5}]
	]}]`), &blocks); err != nil {
		t.Fatal(err)
	}
	part, err := testMessageConverter().slackBlocksToMatrix(context.Background(), nil, nil, blocks, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := "<table><thead><tr><th>Item</th><th>Cost</th></tr></thead><tbody><tr><td>Standard</td><td>$42.00</td></tr><tr><td>Rich</td><td>7.5</td></tr></tbody></table>"
	if part.Content.FormattedBody != want {
		t.Fatalf("unexpected formatted body: %q", part.Content.FormattedBody)
	}
	for _, line := range []string{"Item | Cost |", "Standard | $42.00 |", "Rich | 7.5 |"} {
		if !strings.Contains(part.Content.Body, line) {
			t.Fatalf("plain body lacks %q: %q", line, part.Content.Body)
		}
	}
}
