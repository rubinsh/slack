package slack

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNewTableBlock(t *testing.T) {
	testPayload := `{
		"type":"table",
		"block_id":"test1",
		"rows": [
			[{
				"type":"rich_text",
				"elements": [
					{
						"type":"rich_text_section",
						"elements": [
							{
								"type":"text",
								"text":"Col1"
							}
						]
					}
				]
			},
			{
				"type":"rich_text",
				"elements": [
					{
						"type":"rich_text_section",
						"elements": [
							{
								"type":"text",
								"text":"Col2"
							}
						]
					}
				]
			}],
			[{
				"type":"rich_text",
				"elements": [
					{
						"type":"rich_text_section",
						"elements": [
							{
								"type":"text",
								"text":"Val1"
							}
						]
					}
				]
			},
			{
				"type":"rich_text",
				"elements": [
					{
						"type":"rich_text_section",
						"elements": [
							{
								"type":"text",
								"text":"Val2"
							}
						]
					}
				]
			}]
		]
	}`

	tableBlock := NewTableBlock("test1")

	tableBlock.AddRow(&RichTextBlock{
		Type: MBTRichText,
		Elements: []RichTextElement{
			&RichTextSection{
				Type: RTESection,
				Elements: []RichTextSectionElement{
					&RichTextSectionTextElement{Type: RTSEText, Text: "Col1"},
				},
			},
		},
	}, &RichTextBlock{
		Type: MBTRichText,
		Elements: []RichTextElement{
			&RichTextSection{
				Type: RTESection,
				Elements: []RichTextSectionElement{
					&RichTextSectionTextElement{Type: RTSEText, Text: "Col2"},
				},
			},
		},
	})

	tableBlock.AddRow(&RichTextBlock{
		Type: MBTRichText,
		Elements: []RichTextElement{
			&RichTextSection{
				Type: RTESection,
				Elements: []RichTextSectionElement{
					&RichTextSectionTextElement{Type: RTSEText, Text: "Val1"},
				},
			},
		},
	}, &RichTextBlock{
		Type: MBTRichText,
		Elements: []RichTextElement{
			&RichTextSection{
				Type: RTESection,
				Elements: []RichTextSectionElement{
					&RichTextSectionTextElement{Type: RTSEText, Text: "Val2"},
				},
			},
		},
	})

	assert.Equal(t, tableBlock.BlockType(), MBTTable)
	assert.Equal(t, string(tableBlock.Type), "table")
	assert.Equal(t, tableBlock.BlockID, "test1")
	assert.Equal(t, tableBlock.ID(), "test1")
	assert.Equal(t, len(tableBlock.Rows), 2)
	assert.Equal(t, len(tableBlock.ColumnSettings), 0)

	// Check if marshalled payload matches expected JSON
	marshalled, err := json.Marshal(tableBlock)
	assert.NoError(t, err)

	var expected, actual map[string]interface{}
	err = json.Unmarshal([]byte(testPayload), &expected)
	assert.NoError(t, err)
	err = json.Unmarshal(marshalled, &actual)
	assert.NoError(t, err)

	assert.Equal(t, expected, actual)
}

// Local patch (mautrix-slack fork): plain cells keep their text.
func TestTableBlockPlainCells(t *testing.T) {
	var block TableBlock
	err := json.Unmarshal([]byte(`{"type":"table","rows":[
		[{"type":"raw_text","text":"Item"},{"type":"raw_text","text":"Cost"}],
		[{"type":"raw_text","text":"Standard"},{"type":"raw_number","value":42}],
		[{"type":"raw_text","text":"Shown"},{"type":"raw_number","value":7.5,"text":"$7.50"}]
	]}`), &block)
	assert.NoError(t, err)
	text := func(row, col int) string {
		section := block.Rows[row][col].Elements[0].(*RichTextSection)
		return section.Elements[0].(*RichTextSectionTextElement).Text
	}
	assert.Equal(t, "Item", text(0, 0))
	assert.Equal(t, "Standard", text(1, 0))
	assert.Equal(t, "42", text(1, 1))
	assert.Equal(t, "$7.50", text(2, 1))
}
