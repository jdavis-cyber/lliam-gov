import { cleanup, render } from '@testing-library/react'
import { Streamdown } from 'streamdown'
import { afterEach, describe, expect, it } from 'vitest'

// Streamdown parses raw HTML through hast-util-raw, which drives parse5's
// internal tokenizer. A parse5 major it does not support drops trailing text
// or throws, so these cases guard that dependency pair.
describe('markdown containing raw HTML', () => {
  afterEach(cleanup)

  it('keeps text that follows an inline HTML element', () => {
    const { container } = render(<Streamdown>{'<div>hi</div> tail text'}</Streamdown>)

    expect(container.textContent).toContain('hi tail text')
  })

  it('renders a details block with nested paragraphs', () => {
    const { container } = render(
      <Streamdown>{'<details><summary>S</summary>body text\n\npara\n\n</details>'}</Streamdown>
    )

    expect(container.querySelector('details')?.textContent).toMatch(/S\s*body text\s*para/)
  })
})
